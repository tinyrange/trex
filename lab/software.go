package lab

import (
	"context"
	_ "embed"
	"github.com/tinyrange/trex/script/policy"
	"slices"
	"sync"
)

type SoftwareTitle struct {
	ID      string           `json:"id"`
	Title   string           `json:"title"`
	Targets []SoftwareTarget `json:"targets"`
}

type SoftwareTarget struct {
	OS           string `json:"os"`
	Availability string `json:"availability"`
	Via          string `json:"via,omitempty"`
	Recipe       string `json:"recipe,omitempty"`
	Package      string `json:"package,omitempty"`
}

// SoftwareAlias is a title installed as part of a selectable package.
type SoftwareAlias struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Package string `json:"package"`
}

//go:embed recipes/library.star
var librarySource string
var libraryModule = sync.OnceValues(func() (*policy.Module, error) { return policy.Compile("library.star", librarySource, nil) })

// OverlayCatalog preserves the native capabilities of selected recipes.
func OverlayCatalog(base, extension []Recipe) ([]Recipe, error) {
	all := append(slices.Clone(base), extension...)
	type binding struct {
		ID       string `json:"id"`
		Module   string `json:"module"`
		Function string `json:"function"`
	}
	keys := make([]binding, len(all))
	for i, r := range all {
		keys[i] = binding{r.ID, r.Module, r.Function}
	}
	m, err := libraryModule()
	if err != nil {
		return nil, err
	}
	result, err := m.Call(context.Background(), "overlay", keys, len(base))
	if err != nil {
		return nil, displayError(err)
	}
	var order []int
	if err := policy.Decode(result, &order); err != nil {
		return nil, err
	}
	out := make([]Recipe, 0, len(order))
	for _, i := range order {
		r := all[i]
		r.Media = slices.Clone(r.Media)
		out = append(out, r)
	}
	return out, nil
}

// SoftwareLibrary projects the catalog's installable titles and smoke references.
func SoftwareLibrary(recipes []Recipe, aliases []SoftwareAlias, references []SoftwareTitle) []SoftwareTitle {
	m, err := libraryModule()
	if err != nil {
		panic(err)
	}
	result, err := m.Call(context.Background(), "software_library", recipes, aliases, references)
	if err != nil {
		panic(err)
	}
	var out []SoftwareTitle
	if err := policy.Decode(result, &out); err != nil {
		panic(err)
	}
	return out
}
