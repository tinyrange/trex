// Package alpine reads the current Alpine release from its signed package
// index. Callers name packages; the index decides their versions, because the
// mirror removes a version soon after its successor is published.
package alpine

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tinyrange/trex/archive/apk"
	"github.com/tinyrange/trex/lifecycle"
	storagenative "github.com/tinyrange/trex/storage/native"
	"go.starlark.net/starlark"
)

const mirror = "https://dl-cdn.alpinelinux.org/alpine/v3.22/"

// Architecture is the only architecture the repository serves.
const Architecture = "x86_64"

// Repositories are searched in this order for a package named without one.
var Repositories = []string{"main", "community"}

// The three x86_64 keys shipped by Alpine 3.22 in main/alpine-keys.
//
//go:embed keys/*.pub
var keyFiles embed.FS

// Repository shares the last authenticated index snapshot between its
// callers. Package payloads are opened in memory.
type Repository struct {
	client *http.Client
	keys   map[string]*rsa.PublicKey
	mu     sync.Mutex
	load   chan struct{}
	index  []apk.Package
	loaded time.Time
	expiry time.Time
}

func New() (*Repository, error) {
	entries, err := keyFiles.ReadDir("keys")
	if err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(entries))
	for _, entry := range entries {
		data, err := fs.ReadFile(keyFiles, "keys/"+entry.Name())
		if err != nil {
			return nil, err
		}
		key, err := apk.PublicKey(data)
		if err != nil {
			return nil, fmt.Errorf("Alpine signing key %s: %w", entry.Name(), err)
		}
		keys[entry.Name()] = key
	}
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &Repository{client: client, keys: keys}, nil
}

// Default is the repository one process shares, so its scripts and labs read
// the index once.
var Default = sync.OnceValues(New)

func location(repository, basename string) string {
	return mirror + repository + "/" + Architecture + "/" + basename
}

func (r *Repository) fetchIndex(ctx context.Context) ([]apk.Package, error) {
	var index []apk.Package
	for _, repository := range Repositories {
		file, err := storagenative.HTTPGet(ctx, r.client, location(repository, "APKINDEX.tar.gz"), 16<<20)
		if err != nil {
			return nil, fmt.Errorf("Alpine %s index: %w", repository, err)
		}
		records, err := apk.ReadIndex(file, r.keys)
		if err != nil {
			return nil, fmt.Errorf("Alpine %s index: %w", repository, err)
		}
		for _, record := range records {
			if record.Architecture == Architecture || record.Architecture == "noarch" {
				index = append(index, apk.Package{Repository: repository, Record: record})
			}
		}
	}
	return index, nil
}

// Snapshot returns the authenticated index, read at most once an hour.
func (r *Repository) Snapshot(ctx context.Context) ([]apk.Package, error) {
	for {
		r.mu.Lock()
		if time.Now().Before(r.expiry) {
			index := r.index
			r.mu.Unlock()
			return index, nil
		}
		loading := r.load
		if loading == nil {
			r.load = make(chan struct{})
			r.mu.Unlock()
			break
		}
		r.mu.Unlock()
		select {
		case <-loading:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	index, err := r.fetchIndex(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.index, r.loaded, r.expiry = index, time.Now(), time.Now().Add(time.Hour)
	}
	close(r.load)
	r.load = nil
	return index, err
}

// WithIndex runs build on the index snapshot. The mirror can publish a new
// version and remove the old one while a snapshot is cached, so a failure on
// a cached snapshot is retried once on a fresh index.
func (r *Repository) WithIndex(ctx context.Context, build func([]apk.Package) (starlark.Value, error)) (starlark.Value, error) {
	index, err := r.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	cached := time.Since(r.loaded) > time.Minute
	r.mu.Unlock()
	result, err := build(index)
	if err == nil || !cached || ctx.Err() != nil {
		return result, err
	}
	r.mu.Lock()
	r.expiry = time.Time{}
	r.mu.Unlock()
	if index, err = r.Snapshot(ctx); err != nil {
		return nil, err
	}
	return build(index)
}

// Current finds the version of a package that the index lists.
func Current(index []apk.Package, repository, name string) (apk.Package, bool) {
	i := slices.IndexFunc(index, func(p apk.Package) bool { return p.Repository == repository && p.Name == name })
	if i < 0 {
		return apk.Package{}, false
	}
	return index[i], true
}

// Select names the listed version of each package. A name is "package", found
// in the first repository that lists it, or "repository/package".
func Select(index []apk.Package, names []string) ([]apk.Package, error) {
	selected := make([]apk.Package, 0, len(names))
	for _, name := range names {
		repositories := Repositories
		if repository, rest, ok := strings.Cut(name, "/"); ok {
			repositories, name = []string{repository}, rest
		}
		if !apk.ValidIdentity(name) {
			return nil, fmt.Errorf("alpine: invalid package name %q", name)
		}
		found := false
		for _, repository := range repositories {
			pkg, ok := Current(index, repository, name)
			if ok {
				if !slices.ContainsFunc(selected, func(p apk.Package) bool { return p.ID() == pkg.ID() }) {
					selected = append(selected, pkg)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("the Alpine %s repository does not list %s", strings.Join(repositories, " or "), name)
		}
	}
	return selected, nil
}

func dictionary(fields map[string]starlark.Value) *starlark.Dict {
	d := starlark.NewDict(len(fields))
	for k, v := range fields {
		_ = d.SetKey(starlark.String(k), v)
	}
	return d
}

func source(pkg apk.Package, file, sum starlark.Value) starlark.Value {
	return dictionary(map[string]starlark.Value{
		"file": file, "sha256": sum,
		"expected": dictionary(map[string]starlark.Value{
			"name": starlark.String(pkg.Name), "version": starlark.String(pkg.Version),
			"arch": starlark.String(pkg.Architecture), "size": starlark.MakeInt64(pkg.Size),
			"checksum": starlark.String(pkg.Checksum),
		}),
	})
}

// Fetch downloads one indexed package and checks it against the signed index.
// The result is a source record: the file, its SHA-256 and the index identity
// that read_package in the standard library expects.
func (r *Repository) Fetch(ctx context.Context, pkg apk.Package) (starlark.Value, error) {
	if pkg.Size > 128<<20 {
		return nil, fmt.Errorf("Alpine package %s exceeds the 128MiB package limit", pkg.Name)
	}
	file, err := storagenative.HTTPGet(ctx, r.client, location(pkg.Repository, pkg.Name+"-"+pkg.Version+".apk"), pkg.Size)
	if err != nil {
		return nil, fmt.Errorf("Alpine package %s: %w", pkg.Name, err)
	}
	if err := apk.VerifyPackage(file, pkg.Record, r.keys, 512<<20); err != nil {
		return nil, fmt.Errorf("Alpine package %s: %w", pkg.Name, err)
	}
	sum := sha256.Sum256(file.Data)
	return source(pkg, file, starlark.String(hex.EncodeToString(sum[:]))), nil
}

// Packages returns source records for the named packages at the versions the
// index lists, with their dependency closure when dependencies is set.
// Without fetch the records carry the index identity and no file.
func (r *Repository) Packages(ctx context.Context, names []string, dependencies bool, external []string, fetch bool) (starlark.Value, error) {
	return r.WithIndex(ctx, func(index []apk.Package) (starlark.Value, error) {
		selected, err := Select(index, names)
		if err != nil {
			return nil, err
		}
		if dependencies {
			ids := make([]string, len(selected))
			for i, pkg := range selected {
				ids[i] = pkg.ID()
			}
			if selected, err = apk.Resolve(index, nil, ids, external); err != nil {
				return nil, err
			}
		}
		records := make(starlark.Tuple, len(selected))
		for i, pkg := range selected {
			if !fetch {
				records[i] = source(pkg, starlark.None, starlark.None)
			} else if records[i], err = r.Fetch(ctx, pkg); err != nil {
				return nil, err
			}
		}
		return records, nil
	})
}

func stringList(name string, value starlark.Value) ([]string, error) {
	items, ok := value.(starlark.Iterable)
	if _, text := value.(starlark.String); !ok || text {
		return nil, fmt.Errorf("alpine_packages: %s must be a list of strings", name)
	}
	var out []string
	for item := range starlark.Elements(items) {
		text, ok := starlark.AsString(item)
		if !ok {
			return nil, fmt.Errorf("alpine_packages: %s must be a list of strings", name)
		}
		out = append(out, text)
	}
	return out, nil
}

// PackagesBuiltin implements archive.alpine_packages.
func PackagesBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var nameValues starlark.Value
	externalValues := starlark.Value(starlark.Tuple{})
	dependencies, fetch := false, true
	if err := starlark.UnpackArgs("alpine_packages", args, kwargs, "names", &nameValues, "dependencies?", &dependencies, "external?", &externalValues, "fetch?", &fetch); err != nil {
		return nil, err
	}
	names, err := stringList("names", nameValues)
	if err != nil {
		return nil, err
	}
	external, err := stringList("external", externalValues)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 || len(names) > 256 {
		return nil, fmt.Errorf("alpine_packages: expected 1..256 package names")
	}
	repository, err := Default()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	if resources, err := lifecycle.ForThread(thread); err == nil {
		ctx = resources.Context()
	}
	return repository.Packages(ctx, names, dependencies, external, fetch)
}
