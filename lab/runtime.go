package lab

import (
	"context"
	"errors"
	"fmt"
	"github.com/tinyrange/trex/network/tn5250/web5250"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tinyrange/trex/script/policy"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ethernet"
	"go.starlark.net/starlark"
)

type Surface struct {
	Columns  int               `json:"columns,omitempty"`
	Rows     int               `json:"rows,omitempty"`
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Kind     string            `json:"kind"`
	Display  vmm.DisplaySource `json:"-"`
	Terminal Terminal          `json:"-"`
	Web      *WebSurface       `json:"-"`
	// Station is a 5250 display station session (kind "tn5250"). The editor
	// reaches its screen and input API through the lab, which holds the token.
	Station *web5250.Server `json:"-"`
}

// WebSurface grants HTTP only to the selected running guest.
type WebSurface struct {
	Key       string
	Scheme    string
	Host      string
	Transport http.RoundTripper
}

type Terminal interface {
	Text() string
	Output(context.Context, uint64) ([]byte, uint64, error)
	Input(context.Context, string) error
}

type NodeView struct {
	Phase string `json:"phase"`
	// Since is when the node entered its current phase.
	Since   time.Time `json:"since,omitzero"`
	Message string    `json:"message,omitempty"`
	// Activity is the latest line on a starting or running guest's serial
	// console, so the editor can show what the system is doing.
	Activity string `json:"activity,omitempty"`
	// Services are the node's exposed guest ports and where they listen.
	Services []Service `json:"services,omitempty"`
	Surfaces []Surface `json:"surfaces"`
	Address  string    `json:"address,omitempty"`
	Observed bool      `json:"addressObserved,omitempty"`
	Log      []string  `json:"log,omitempty"`
	// LogTimes holds when each Log entry was recorded, index for index.
	LogTimes []time.Time `json:"logTimes,omitempty"`
}

type View struct {
	Definition Definition          `json:"definition"`
	Applied    *Definition         `json:"applied,omitempty"`
	State      string              `json:"state"`
	Nodes      map[string]NodeView `json:"nodes"`
	Operation  []Change            `json:"operation"`
	Error      string              `json:"error,omitempty"`
}

type Guest interface {
	Surfaces() []Surface
	Close() error
}

type StartRequest struct {
	service           string
	clusterCredential [4]byte
	Node              Node
	Recipe            Recipe
	Switch            *ethernet.Switch
	Domain            Guest
	Phase             func(string, string)
	Log               func(string)
	Address           func(string)
}

type Factory interface {
	Start(context.Context, StartRequest) (Guest, error)
}

type DraftStore interface {
	Save(Definition) error
}

// Manager serializes mutations of a running lab. The active definition tracks
// resources that exist after each completed step, including partial failures.
type Manager struct {
	ctx     context.Context
	factory Factory
	store   DraftStore
	check   MediaCheck
	recipes map[string]Recipe

	mu        sync.RWMutex
	draft     Definition
	active    Definition
	state     string
	err       string
	nodeViews map[string]NodeView
	changes   []Change
	switches  map[string]*networkSegment
	guests    map[string]Guest
	cancel    context.CancelFunc
	done      chan struct{}
	forward   forwards
}

func NewManager(ctx context.Context, initial Definition, recipes []Recipe, f Factory, store DraftStore, check MediaCheck) *Manager {
	types := make(map[string]Recipe, len(recipes))
	for _, recipe := range recipes {
		types[recipe.ID] = recipe
	}
	m := &Manager{ctx: ctx, factory: f, store: store, check: check, recipes: types,
		draft: initial.Clone(), active: Blank(), state: "idle", nodeViews: make(map[string]NodeView),
		switches: make(map[string]*networkSegment), guests: make(map[string]Guest)}
	go m.forwardLoop()
	normalized, err := initial.normalized(types)
	if err != nil {
		m.state, m.err = "failed", err.Error()
	} else {
		m.draft = normalized
	}
	return m
}

func (m *Manager) View() View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.view()
}

func (m *Manager) NodeAddress(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.nodeAddress(id, m.switches[m.active.Network(id)]).Address
}

func (m *Manager) nodeAddress(id string, segment *networkSegment) NodeView {
	info := m.nodeViews[id]
	if segment != nil && info.Phase == "running" && m.guests[id] != nil {
		if address := segment.address(id); address.IsValid() {
			info.Address, info.Observed = address.String(), true
		}
	}
	return info
}

func (m *Manager) view() View {
	v := View{Definition: m.draft.Clone(), State: m.state, Error: m.err, Nodes: make(map[string]NodeView),
		Operation: append([]Change{}, m.changes...)}
	if len(m.active.Nodes) != 0 {
		active := m.active.Clone()
		v.Applied = &active
	}
	for id := range m.nodeViews {
		info := m.nodeAddress(id, m.switches[m.active.Network(id)])
		recent := max(0, len(info.Log)-viewLogEntries)
		info.Log = append([]string(nil), info.Log[recent:]...)
		info.LogTimes = append([]time.Time(nil), info.LogTimes[min(recent, len(info.LogTimes)):]...)
		if info.Phase == "running" || info.Phase == "starting" {
			info.Activity = activity(info.Surfaces)
		}
		if n, ok := m.active.Node(id); ok {
			info.Services = m.services(n)
		}
		v.Nodes[id] = info
	}
	return v
}

func (m *Manager) lanAddress(network string, segment *networkSegment, label string) netip.Addr {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.switches[network] != segment {
		return netip.Addr{}
	}
	var idMatch, nameMatch string
	var idCount, nameCount int
	for _, node := range m.active.Nodes {
		if node.ID == network || m.active.Network(node.ID) != network || m.nodeViews[node.ID].Phase != "running" {
			continue
		}
		if dnsLabel(node.ID) == label {
			idMatch = node.ID
			idCount++
		}
		if dnsLabel(node.Name) == label {
			nameMatch = node.ID
			nameCount++
		}
	}
	if idCount != 0 {
		if idCount != 1 {
			return netip.Addr{}
		}
		nameMatch, nameCount = idMatch, 1
	}
	if nameCount != 1 {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(m.nodeAddress(nameMatch, segment).Address)
	return ip
}

func (m *Manager) Plan(d Definition) Plan {
	m.mu.RLock()
	defer m.mu.RUnlock()
	normalized, err := d.normalized(m.recipes)
	if err != nil {
		return Plan{Issues: []Issue{{Message: err.Error()}}}
	}
	return Diff(normalized, m.active, m.recipes, m.check)
}

func (m *Manager) Save(d Definition) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var allowed bool
	if err := graphCall(m.ctx, "save_allowed", &allowed, d.Version, len(d.Nodes), len(d.Links)); err != nil {
		return View{}, err
	}
	if !allowed {
		return View{}, errors.New("invalid lab definition version or size")
	}
	normalized, err := d.normalized(m.recipes)
	if err != nil {
		return View{}, err
	}
	if err := m.save(normalized); err != nil {
		return View{}, err
	}
	return m.view(), nil
}

func (m *Manager) save(d Definition) error {
	if m.store != nil {
		if err := m.store.Save(d); err != nil {
			return err
		}
	}
	m.draft = d.Clone()
	return nil
}

func (m *Manager) Apply(d Definition) (View, error) { return m.start(d, true) }

// Run brings the running lab to d and leaves the saved definition as it is,
// so a subset of the saved machines can be started or stopped.
func (m *Manager) Run(d Definition) (View, error) { return m.start(d, false) }

func (m *Manager) start(d Definition, save bool) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var plan Plan
	step := func(name string, run func() (starlark.Value, error)) starlark.Value {
		return starlark.NewBuiltin(name, func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
			return run()
		})
	}
	prepare := step("plan", func() (starlark.Value, error) {
		normalized, err := d.normalized(m.recipes)
		if err != nil {
			return nil, err
		}
		d = normalized
		plan = Diff(d, m.active, m.recipes, m.check)
		return policy.Value(plan.Issues)
	})
	persist := step("persist", func() (starlark.Value, error) { return starlark.None, m.save(d) })
	schedule := starlark.NewBuiltin("schedule", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var state string
		if err := starlark.UnpackArgs(b.Name(), a, k, "state", &state); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(m.ctx)
		done := make(chan struct{})
		m.cancel, m.done, m.changes = cancel, done, plan.Changes
		m.state, m.err = state, ""
		go func() {
			defer cancel()
			m.finish(done, m.apply(ctx, d, plan))
		}()
		return starlark.None, nil
	})
	if err := graphCall(m.ctx, "begin_operation", nil, m.done != nil, save, prepare, persist, schedule); err != nil {
		return View{}, displayError(err)
	}
	return m.view(), nil
}

func (m *Manager) finish(done chan struct{}, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done != done {
		close(done)
		return
	}
	m.err = ""
	if err != nil {
		m.err = err.Error()
	}
	if err := graphCall(context.Background(), "finish_state", &m.state, len(m.active.Nodes), m.err); err != nil {
		m.state, m.err = "failed", err.Error()
	}
	m.cancel, m.done = nil, nil
	close(done)
}

func (m *Manager) Stop() View {
	m.mu.Lock()
	defer m.mu.Unlock()
	var needed bool
	if err := graphCall(context.Background(), "stop_needed", &needed, m.state, m.done != nil, len(m.active.Nodes)); err != nil {
		m.state, m.err = "failed", err.Error()
		return m.view()
	}
	if !needed {
		return m.view()
	}
	previous := m.done
	if m.cancel != nil {
		m.cancel()
	}
	done := make(chan struct{})
	m.state, m.done, m.cancel = "stopping", done, nil
	// Stop waits for the in-flight apply to release any uncommitted resources.
	go func() {
		if previous != nil {
			<-previous
		}
		m.mu.Lock()
		m.err = ""
		nodes := append([]Node(nil), m.active.Nodes...)
		m.mu.Unlock()
		m.finish(done, m.stopNodes(nodes))
	}()
	return m.view()
}

func (m *Manager) Shutdown() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	done := m.done
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	m.mu.RLock()
	nodes := append([]Node(nil), m.active.Nodes...)
	m.mu.RUnlock()
	_ = m.stopNodes(nodes)
}

func (m *Manager) Surface(id, surface string) (Surface, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.nodeViews[id].Surfaces {
		if s.ID == surface {
			return s, true
		}
	}
	return Surface{}, false
}

func (m *Manager) setNode(id, phase, message string, surfaces []Surface) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info := m.nodeViews[id]
	if info.Phase != phase || info.Since.IsZero() {
		info.Since = time.Now()
	}
	info.Phase, info.Message, info.Surfaces = phase, message, append([]Surface{}, surfaces...)
	m.nodeViews[id] = info
	m.appendLog(id, phase+" — "+message)
}

// setProgress reports a phase change of a node that may already be running,
// keeping its surfaces. A stopped or failed node is not revived.
func (m *Manager) setProgress(id, phase, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, ok := m.nodeViews[id]
	if !ok || info.Phase == "stopped" || info.Phase == "failed" {
		return
	}
	if info.Phase == phase && info.Message == message {
		return
	}
	if info.Phase != phase {
		info.Since = time.Now()
	}
	info.Phase, info.Message = phase, message
	m.nodeViews[id] = info
	m.appendLog(id, phase+" — "+message)
}

// activity is the latest non-empty line of a node's serial console.
func activity(surfaces []Surface) string {
	for _, s := range surfaces {
		if s.ID != "serial" || s.Terminal == nil {
			continue
		}
		text := s.Terminal.Text()
		if len(text) > 8192 {
			text = text[len(text)-8192:]
		}
		lines := strings.Split(ansiSequence.ReplaceAllString(text, ""), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return -1
				}
				return r
			}, lines[i]))
			if line != "" {
				if len(line) > 160 {
					line = line[:160] + "…"
				}
				return line
			}
		}
	}
	return ""
}

// ansiSequence matches terminal control sequences and OSC strings.
var ansiSequence = regexp.MustCompile("\x1b(\\[[0-?]*[ -/]*[@-~]|\\][^\x07\x1b]*(\x07|\x1b\\\\)|[@-Z\\\\-_])")

// A node retains its last nodeLogEntries log entries, so a long image
// construction or a script traceback keeps the lines that explain a failure.
// The polled view carries the last viewLogEntries; Log returns them all.
const (
	nodeLogEntries  = 2000
	nodeLogLine     = 2000
	viewLogEntries  = 200
	logTrimmedEntry = "…"
)

// LogEntry is one retained line of a node's log.
type LogEntry struct {
	Time time.Time `json:"time,omitzero"`
	Text string    `json:"text"`
}

// Log returns every log entry the lab retains for a node, oldest first.
func (m *Manager) Log(id string) ([]LogEntry, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	info, ok := m.nodeViews[id]
	if !ok {
		return nil, false
	}
	entries := make([]LogEntry, len(info.Log))
	for i, text := range info.Log {
		entries[i].Text = text
		if i < len(info.LogTimes) {
			entries[i].Time = info.LogTimes[i]
		}
	}
	return entries, true
}

func (m *Manager) appendLog(id, entry string) {
	info := m.nodeViews[id]
	if len(entry) > nodeLogLine {
		entry = strings.ToValidUTF8(entry[:nodeLogLine], "") + logTrimmedEntry
	}
	if len(info.LogTimes) != len(info.Log) {
		info.LogTimes = make([]time.Time, len(info.Log)) // entries recorded before times were kept
	}
	if len(info.Log) >= nodeLogEntries {
		copy(info.Log, info.Log[1:])
		info.Log = info.Log[:nodeLogEntries-1]
		copy(info.LogTimes, info.LogTimes[1:])
		info.LogTimes = info.LogTimes[:nodeLogEntries-1]
	}
	info.Log = append(info.Log, entry)
	info.LogTimes = append(info.LogTimes, time.Now())
	m.nodeViews[id] = info
}

func (m *Manager) stopNodes(nodes []Node) error {
	var order []string
	if err := graphCall(context.Background(), "startup_order", &order, nodes, graphCatalog(m.recipes), true); err != nil {
		return err
	}
	byID := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	var result error
	for _, id := range order {
		n := byID[id]
		m.mu.Lock()
		guest := m.guests[n.ID]
		if segment := m.switches[n.ID]; segment != nil {
			_ = segment.observer.Close()
		}
		segment := m.switches[m.active.Network(n.ID)]
		delete(m.guests, n.ID)
		delete(m.switches, n.ID)
		if view, exists := m.nodeViews[n.ID]; exists {
			view.Phase, view.Message, view.Address, view.Observed = "stopped", "Node stopped", "", false
			view.Surfaces = []Surface{}
			m.nodeViews[n.ID] = view
			m.appendLog(n.ID, "stopped — Node stopped")
		}
		m.active.Nodes = slices.DeleteFunc(m.active.Nodes, func(node Node) bool { return node.ID == n.ID })
		m.active.Links = slices.DeleteFunc(m.active.Links, func(link Link) bool { return link.A.Node == n.ID || link.B.Node == n.ID })
		m.mu.Unlock()
		if guest != nil {
			if err := guest.Close(); err != nil {
				result = errors.Join(result, fmt.Errorf("stop %s: %w", n.Name, err))
			}
		}
		if segment != nil {
			segment.forget(n.ID)
		}
	}
	return result
}

func (m *Manager) apply(ctx context.Context, draft Definition, plan Plan) error {
	m.mu.Lock()
	active := m.active.Clone()
	for id := range m.nodeViews {
		if _, live := m.active.Node(id); !live {
			delete(m.nodeViews, id)
		}
	}
	m.mu.Unlock()
	stop := starlark.NewBuiltin("stop", func(_ *starlark.Thread, _ *starlark.Builtin, a starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
		var ids []string
		if err := policy.Decode(a[0], &ids); err != nil {
			return nil, err
		}
		var nodes []Node
		for _, id := range ids {
			if n, ok := active.Node(id); ok {
				nodes = append(nodes, n)
			}
		}
		return starlark.None, m.stopNodes(nodes)
	})
	ensure := starlark.NewBuiltin("ensure", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var id, backend, network, domain, message string
		if err := starlark.UnpackArgs(b.Name(), a, k, "id", &id, "backend", &backend, "network", &network, "domain", &domain, "message", &message); err != nil {
			return nil, err
		}
		n, ok := draft.Node(id)
		if !ok {
			return nil, fmt.Errorf("unknown node %q", id)
		}
		return starlark.None, m.ensureNode(ctx, draft, n, backend, network, domain, message)
	})
	return graphCall(ctx, "reconcile", nil, draft, active, plan.Changes, graphCatalog(m.recipes), stop, ensure)
}

func (m *Manager) ensureNode(ctx context.Context, draft Definition, n Node, backend, network, controller, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := m.recipes[n.Recipe]
	m.mu.RLock()
	_, alreadyRunning := m.active.Node(n.ID)
	var switcher *ethernet.Switch
	segment := m.switches[network]
	if segment != nil {
		switcher = segment.switcher
	}
	domain := m.guests[controller]
	m.mu.RUnlock()
	var started Guest
	if !alreadyRunning {
		if backend == "switch" {
			m.mu.Lock()
			m.switches[n.ID] = newNetworkSegment()
			m.mu.Unlock()
			m.setNode(n.ID, "running", message, nil)
		} else {
			var guest Guest
			var err error
			if backend == "router" {
				guest, err = startDHCPRouter(m.ctx, n, r, segment, func(label string) netip.Addr {
					return m.lanAddress(network, segment, label)
				})
			} else {
				m.setNode(n.ID, "preparing", message, nil)
				var credential [4]byte
				if segment != nil {
					credential = segment.clusterCredential
				}
				guest, err = m.factory.Start(ctx, StartRequest{service: backend, clusterCredential: credential, Node: n, Recipe: r, Switch: switcher, Domain: domain,
					Phase: func(phase, message string) {
						m.mu.RLock()
						_, live := m.guests[n.ID]
						m.mu.RUnlock()
						if live {
							m.setProgress(n.ID, phase, message)
						} else {
							m.setNode(n.ID, phase, message, nil)
						}
					},
					Log: func(entry string) {
						m.mu.Lock()
						defer m.mu.Unlock()
						if info, ok := m.nodeViews[n.ID]; ok && info.Phase != "stopped" {
							m.appendLog(n.ID, entry)
						}
					},
					Address: func(address string) {
						m.mu.Lock()
						defer m.mu.Unlock()
						if info, ok := m.nodeViews[n.ID]; ok && info.Phase != "stopped" {
							if address == "" && segment != nil {
								segment.forget(n.ID)
							}
							info.Address = address
							m.nodeViews[n.ID] = info
						}
					},
				})
			}
			if err != nil {
				m.setNode(n.ID, "failed", err.Error(), nil)
				return fmt.Errorf("%s: %w", n.Name, err)
			}
			m.mu.Lock()
			m.guests[n.ID] = guest
			started = guest
			m.mu.Unlock()
			message := "Machine started"
			if status, ok := guest.(interface{ Message() string }); ok && status.Message() != "" {
				message = status.Message()
			}
			// A guest that knows its readiness signal stays starting until
			// the operating system shows it.
			booting, watched := guest.(interface{ Booting() bool })
			if watched && booting.Booting() {
				m.setNode(n.ID, "starting", "Starting the operating system", guest.Surfaces())
				if !booting.Booting() {
					m.setProgress(n.ID, "running", message)
				}
			} else {
				m.setNode(n.ID, "running", message, guest.Surfaces())
			}
			if source, ok := guest.(interface{ Address() string }); ok && switcher != nil && source.Address() != "" {
				m.mu.Lock()
				info := m.nodeViews[n.ID]
				info.Address = source.Address()
				m.nodeViews[n.ID] = info
				m.mu.Unlock()
			}
		}
	}
	m.mu.Lock()
	index := slices.IndexFunc(m.active.Nodes, func(other Node) bool { return other.ID == n.ID })
	if index >= 0 {
		m.active.Nodes[index] = n
	} else {
		m.active.Nodes = append(m.active.Nodes, n)
	}
	m.active.Links = m.active.Links[:0]
	for _, link := range draft.Links {
		_, a := m.active.Node(link.A.Node)
		_, b := m.active.Node(link.B.Node)
		if a && b {
			m.active.Links = append(m.active.Links, link)
		}
	}
	m.active.Name = draft.Name
	m.mu.Unlock()
	if status, ok := started.(interface {
		Done() <-chan struct{}
		Err() error
	}); ok {
		go func() {
			<-status.Done()
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.guests[n.ID] != started {
				return
			}
			delete(m.guests, n.ID)
			m.active.Nodes = slices.DeleteFunc(m.active.Nodes, func(other Node) bool { return other.ID == n.ID })
			m.active.Links = slices.DeleteFunc(m.active.Links, func(link Link) bool { return link.A.Node == n.ID || link.B.Node == n.ID })
			info := m.nodeViews[n.ID]
			info.Phase, info.Message, info.Surfaces, info.Address = "stopped", "The guest shut down", []Surface{}, ""
			if err := status.Err(); err != nil {
				info.Phase, info.Message = "failed", err.Error()
			}
			m.nodeViews[n.ID] = info
			m.appendLog(n.ID, info.Phase+" — "+info.Message)
			if len(m.active.Nodes) == 0 && m.done == nil {
				m.state = "idle"
			}
		}()
	}
	return nil
}

// PlainText removes terminal control sequences and control characters from
// console output, keeping line breaks and tabs.
func PlainText(text string) string {
	text = strings.ReplaceAll(ansiSequence.ReplaceAllString(text, ""), "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, text)
}

// Node returns one node's current state as the polled view reports it.
func (m *Manager) Node(id string) (NodeView, bool) {
	view, ok := m.View().Nodes[id]
	return view, ok
}
