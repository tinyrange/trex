package lab

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/tinyrange/trex/archive/apk"
	"github.com/tinyrange/trex/archive/apk/alpine"
	"go.starlark.net/starlark"
)

const maxAlpineChoices = 32

// AlpineRepository is the signed Alpine index one lab searches and builds
// its guests from.
type AlpineRepository struct{ *alpine.Repository }

// alpineBase names the packages every Alpine guest boots from. The lab takes
// whichever version the release's signed main index lists when the guest is
// built: the mirror removes a version soon after its successor is published.
var alpineBase = []string{"main/busybox", "main/musl", "main/linux-virt"}

// NewAlpineRepository returns the repository the process shares.
func NewAlpineRepository() (*AlpineRepository, error) {
	repository, err := alpine.Default()
	if err != nil {
		return nil, err
	}
	return &AlpineRepository{repository}, nil
}

type AlpinePackage struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Repository  string `json:"repository"`
}

// Search queries both authenticated repositories using names and descriptions.
func (a *AlpineRepository) Search(ctx context.Context, query string) ([]AlpinePackage, error) {
	terms := strings.Fields(strings.ToLower(query))
	results := []AlpinePackage{}
	if len(terms) == 0 {
		return results, nil
	}
	index, err := a.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	type match struct {
		pkg  apk.Package
		rank int
	}
	var matches []match
	for _, pkg := range index {
		switch pkg.Name {
		case "busybox", "musl", "linux-virt":
			// These are supplied by the boot recipe itself.
			continue
		}
		name := strings.ToLower(pkg.Name)
		text := name + " " + strings.ToLower(pkg.Description)
		if slices.ContainsFunc(terms, func(term string) bool { return !strings.Contains(text, term) }) {
			continue
		}
		rank := 3
		switch {
		case name == terms[0]:
			rank = 0
		case strings.HasPrefix(name, terms[0]):
			rank = 1
		case strings.Contains(name, terms[0]):
			rank = 2
		}
		matches = append(matches, match{pkg, rank})
	}
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), strings.Compare(a.pkg.Name, b.pkg.Name), strings.Compare(a.pkg.ID(), b.pkg.ID()))
	})
	for _, m := range matches[:min(len(matches), 100)] {
		p := m.pkg
		results = append(results, AlpinePackage{p.ID(), p.Name, p.Version, p.Description, p.Repository})
	}
	return results, nil
}

func alpineChoices(value any) ([]string, bool) {
	switch value.(type) {
	case []string, []any:
	default:
		return nil, false
	}
	ids, valid := softwareChoices(value)
	if !valid || len(ids) > maxAlpineChoices {
		return nil, false
	}
	for _, id := range ids {
		repo, spec, _ := strings.Cut(id, "/")
		name, version, _ := strings.Cut(spec, "=")
		if (repo != "main" && repo != "community") || !apk.ValidIdentity(name) || !apk.ValidIdentity(version) {
			return nil, false
		}
	}
	return ids, true
}

func baseAlpinePackages(base starlark.Tuple) ([]apk.Package, error) {
	packs := make([]apk.Package, 0, len(base))
	for _, item := range base {
		record, ok := item.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("alpine: expected a base package record")
		}
		name, nameOK := starlark.AsString(value(record, "name"))
		version, versionOK := starlark.AsString(value(record, "version"))
		if !nameOK || !versionOK {
			return nil, fmt.Errorf("alpine: invalid base package record")
		}
		list := func(key string) []string {
			var out []string
			if items, ok := value(record, key).(starlark.Iterable); ok {
				for item := range starlark.Elements(items) {
					if text, ok := starlark.AsString(item); ok {
						out = append(out, text)
					}
				}
			}
			return out
		}
		packs = append(packs, apk.Package{Record: apk.Record{
			Name: name, Version: version, Dependencies: list("depends"), Provides: list("provides"),
		}})
	}
	return packs, nil
}

// currentSelections keeps each selected package and moves a version the
// index no longer lists to the one it lists now. moved describes each change.
func currentSelections(index []apk.Package, ids []string) (selected, moved []string, err error) {
	listed := make(map[string]bool, len(index))
	for _, pkg := range index {
		listed[pkg.ID()] = true
	}
	for _, id := range ids {
		if !listed[id] {
			repository, spec, _ := strings.Cut(id, "/")
			name, version, _ := strings.Cut(spec, "=")
			current, ok := alpine.Current(index, repository, name)
			if !ok {
				return nil, nil, fmt.Errorf("Alpine package %s is no longer in the %s repository", name, repository)
			}
			moved = append(moved, fmt.Sprintf("%s %s is no longer published; using %s", name, version, current.Version))
			id = current.ID()
		}
		if !slices.Contains(selected, id) {
			selected = append(selected, id)
		}
	}
	return selected, moved, nil
}

// base returns the boot packages at the versions the signed index lists.
func (a *AlpineRepository) base(ctx context.Context) (starlark.Value, error) {
	return a.Packages(ctx, alpineBase, false, nil, true)
}

func (a *AlpineRepository) materialize(ctx context.Context, base starlark.Tuple, ids []string, memoryMiB int, log func(string)) (starlark.Value, error) {
	preinstalled, err := baseAlpinePackages(base)
	if err != nil {
		return nil, err
	}
	return a.WithIndex(ctx, func(index []apk.Package) (starlark.Value, error) {
		wanted, moved, err := currentSelections(index, ids)
		if err != nil {
			return nil, err
		}
		selected, err := apk.Resolve(index, preinstalled, wanted, []string{"initramfs-generator"})
		if err != nil {
			return nil, err
		}
		var size, installed int64
		for _, pkg := range selected {
			if pkg.Size > 128<<20 || pkg.InstalledSize < 0 || pkg.InstalledSize > 512<<20 {
				return nil, fmt.Errorf("Alpine package %s exceeds the image builder size limit", pkg.Name)
			}
			size += pkg.Size
			installed += pkg.InstalledSize
		}
		if size > 192<<20 || installed > min(384<<20, int64(memoryMiB)<<19) {
			return nil, fmt.Errorf("the selected Alpine packages exceed this guest's image budget")
		}
		records := make(starlark.Tuple, len(selected))
		for i, pkg := range selected {
			if records[i], err = a.Fetch(ctx, pkg); err != nil {
				return nil, err
			}
		}
		if log != nil {
			for _, note := range moved {
				log(note)
			}
		}
		return records, nil
	})
}
