// Package lab describes and operates a collection of machines and isolated
// networks. Definitions contain portable recipe and media references.
package lab

import (
	"context"
	"slices"
	"strings"
)

type Definition struct {
	Version int    `json:"version"`
	Name    string `json:"name"`
	Nodes   []Node `json:"nodes"`
	Links   []Link `json:"links"`
}

func Blank() Definition {
	return Definition{Version: 1, Name: "Untitled lab", Nodes: []Node{}, Links: []Link{}}
}

type Node struct {
	expectedVotes int               // Applied disk setting, retained if a later member fails to start.
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Recipe        string            `json:"recipe"`
	X             float64           `json:"x"`
	Y             float64           `json:"y"`
	Config        map[string]any    `json:"config"`
	Media         map[string]string `json:"media"`
	// Expose lists guest TCP ports the lab forwards from the host while the
	// node runs. Changing it never rebuilds the guest.
	Expose []int `json:"expose,omitempty"`
}

type End struct {
	Node string `json:"node"`
	Port string `json:"port"`
}

type Link struct {
	A End `json:"a"`
	B End `json:"b"`
}

type Option struct {
	Value any    `json:"value"`
	Label string `json:"label"`
}

type Field struct {
	Key     string   `json:"key"`
	Label   string   `json:"label"`
	Group   string   `json:"group"`
	Kind    string   `json:"kind"`
	Default any      `json:"default,omitempty"`
	Options []Option `json:"options,omitempty"`
	Impact  string   `json:"impact"`
	Help    string   `json:"help,omitempty"`
	Min     int      `json:"min,omitempty"`
	Max     int      `json:"max,omitempty"`
	// EncodePassword prepares a password field's guest credential for storage.
	// The saved value is hex encoded and the recipe receives the decoded bytes.
	EncodePassword func(string) ([]byte, error) `json:"-"`
}

type Media struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Hint    string `json:"hint"`
	Kind    string `json:"kind"`
	When    string `json:"when,omitempty"`
	Equals  string `json:"equals,omitempty"` // One value, or alternatives separated by "|".
	Default string `json:"default,omitempty"`
}

type Port struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

type Recipe struct {
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	ReleaseYear int     `json:"releaseYear,omitempty"`
	Family      string  `json:"family"`
	Group       string  `json:"group"`
	Description string  `json:"description"`
	Fields      []Field `json:"fields"`
	Media       []Media `json:"media"`
	Ports       []Port  `json:"ports"`
	Blocked     string  `json:"blocked,omitempty"`
	Hint        string  `json:"hint,omitempty"`
	// Verified records evidence that the system has worked inside the lab:
	// the date and what was observed. Empty means not yet proven in the lab.
	Verified          string         `json:"verified,omitempty"`
	Function          string         `json:"-"`
	Module            string         `json:"-"`
	Backend           string         `json:"-"`
	ClusterMember     bool           `json:"-"`
	PrepareFlag       string         `json:"-"`
	PrepareConfig     map[string]any `json:"-"`
	AbsolutePointer   bool           `json:"-"`
	DomainController  string         `json:"domainController,omitempty"`
	LegacyController  string         `json:"legacyController,omitempty"`
	ProvidesDomain    bool           `json:"-"`
	FixedComputerName bool           `json:"-"`
	// BuildData supplies launcher-owned bytes to the recipe's configuration.
	BuildData map[string][]byte `json:"-"`
	// ImageInputs resolves additional private bytes when this recipe is built.
	ImageInputs func(context.Context) (map[string][]byte, error) `json:"-"`
}

func (r Recipe) UsesQEMU() bool {
	return r.Backend == "qemu"
}

type Template struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Definition  Definition `json:"definition"`
}

type Issue struct {
	Node    string `json:"node,omitempty"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

type Change struct {
	Node   string `json:"node"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

type Plan struct {
	Changes []Change `json:"changes"`
	Issues  []Issue  `json:"issues"`
}

type MediaCheck func(recipe Recipe, slot Media, ref string) error

func (n Node) Value(r Recipe, key string) any {
	if value, ok := n.Config[key]; ok {
		if key == "software" {
			if choices, valid := softwareChoices(value); valid {
				return choices
			}
		}
		if key == "packages" {
			if choices, valid := alpineChoices(value); valid {
				return choices
			}
		}
		return value
	}
	for _, f := range r.Fields {
		if f.Key == key {
			return f.Default
		}
	}
	return nil
}

func (n Node) String(r Recipe, key string) string {
	value, _ := n.Value(r, key).(string)
	return value
}

func (d Definition) Node(id string) (Node, bool) {
	for _, n := range d.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}

// Clone keeps snapshots owned by the caller, including draft values in JSON maps.
func (d Definition) Clone() Definition {
	out := Definition{Version: d.Version, Name: d.Name, Nodes: make([]Node, len(d.Nodes)), Links: append([]Link{}, d.Links...)}
	for i, n := range d.Nodes {
		out.Nodes[i] = n
		out.Nodes[i].Expose = slices.Clone(n.Expose)
		out.Nodes[i].Config = make(map[string]any, len(n.Config))
		for k, v := range n.Config {
			switch values := v.(type) {
			case []string:
				v = slices.Clone(values)
			case []any:
				v = slices.Clone(values)
			}
			out.Nodes[i].Config[k] = v
		}
		out.Nodes[i].Media = make(map[string]string, len(n.Media))
		for k, v := range n.Media {
			out.Nodes[i].Media[k] = v
		}
	}
	return out
}

func (d Definition) normalized(catalog map[string]Recipe) (Definition, error) {
	var result struct {
		Definition Definition
		Votes      map[string]int
	}
	if err := graphCall(context.Background(), "normalize", &result, d, graphCatalog(catalog)); err != nil {
		return Definition{}, err
	}
	for i := range result.Definition.Nodes {
		n := &result.Definition.Nodes[i]
		n.expectedVotes = result.Votes[n.ID]
	}
	return result.Definition, nil
}

func isController(n Node, r Recipe) bool {
	return r.ProvidesDomain && n.String(r, "role") == "domain-controller"
}

func isSwitch(r Recipe) bool    { return r.Function == "switch" }
func isRouter(r Recipe) bool    { return r.Function == "router" }
func isWebServer(r Recipe) bool { return r.Function == "web_server" }

func (d Definition) Network(id string) string {
	return d.networkEnd(id).Node
}

func (d Definition) networkEnd(id string) End {
	for _, l := range d.Links {
		if l.A.Node == id {
			return l.B
		}
		if l.B.Node == id {
			return l.A
		}
	}
	return End{}
}

func softwareChoices(value any) ([]string, bool) {
	selected := []string{}
	switch v := value.(type) {
	case string: // Version 1 definitions originally stored one package.
		if v != "" {
			selected = append(selected, v)
		}
	case []string:
		selected = append(selected, v...)
	case []any:
		for _, choice := range v {
			id, ok := choice.(string)
			if !ok {
				return nil, false
			}
			selected = append(selected, id)
		}
	default:
		return nil, false
	}
	slices.Sort(selected)
	return slices.Compact(selected), true
}

func (m Media) Active(n Node, r Recipe) bool {
	if m.When == "software" {
		choices, _ := softwareChoices(n.Value(r, m.When))
		return slices.Contains(choices, m.Equals)
	}
	return m.When == "" || slices.Contains(strings.Split(m.Equals, "|"), n.String(r, m.When))
}

func (m Media) Reference(n Node) string {
	if ref := n.Media[m.Key]; ref != "" {
		return ref
	}
	return m.Default
}

// Validate returns graph and recipe errors, plus missing media when check is
// supplied. The editor may save an incomplete draft.
func Validate(d Definition, catalog map[string]Recipe, check MediaCheck) []Issue {
	media, router := validationBindings(catalog, check)
	var issues []Issue
	if err := graphCall(context.Background(), "validate", &issues, d, graphCatalog(catalog), media, router); err != nil {
		return []Issue{{Message: err.Error()}}
	}
	return issues
}

// Diff compares the proposed topology with the resources actually running.
func Diff(d, actual Definition, catalog map[string]Recipe, check MediaCheck) Plan {
	p := Plan{Changes: []Change{}, Issues: Validate(d, catalog, check)}
	votes := map[string]int{}
	for _, n := range actual.Nodes {
		if n.expectedVotes != 0 {
			votes[n.ID] = n.expectedVotes
		}
	}
	if err := graphCall(context.Background(), "changes", &p.Changes, d, actual, graphCatalog(catalog), votes); err != nil {
		p.Issues = append(p.Issues, Issue{Message: err.Error()})
	}
	return p
}
