package lab

import (
	"context"
	_ "embed"
	"fmt"
	"github.com/tinyrange/trex/archive/apk"
	"github.com/tinyrange/trex/script/policy"
	"go.starlark.net/starlark"
	"net/netip"
	"regexp"
	"strings"
	"sync"
)

//go:embed recipes/graph.star
var graphSource string

var graphModule = sync.OnceValues(func() (*policy.Module, error) {
	patterns := sync.Map{}
	bindings := starlark.StringDict{}
	bindings["matches"] = starlark.NewBuiltin("matches", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var pattern, text string
		if err := starlark.UnpackArgs(b.Name(), a, k, "pattern", &pattern, "value", &text); err != nil {
			return nil, err
		}
		compiled, found := patterns.Load(pattern)
		if !found {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return nil, err
			}
			compiled, _ = patterns.LoadOrStore(pattern, re)
		}
		return starlark.Bool(compiled.(*regexp.Regexp).MatchString(text)), nil
	})
	stringFunc := func(name string, fn func(string) starlark.Value) {
		bindings[name] = starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
			var value string
			if err := starlark.UnpackArgs(b.Name(), a, k, "value", &value); err != nil {
				return nil, err
			}
			return fn(value), nil
		})
	}
	stringFunc("ipv4_prefix", func(s string) starlark.Value {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return starlark.None
		}
		return starlark.Bool(usableLANIP(p.Addr()))
	})
	stringFunc("valid_apk_selection", func(s string) starlark.Value {
		repo, spec, _ := strings.Cut(s, "/")
		name, version, _ := strings.Cut(spec, "=")
		return starlark.Bool((repo == "main" || repo == "community") && apk.ValidIdentity(name) && apk.ValidIdentity(version))
	})
	stringFunc("check_web_routes", func(s string) starlark.Value {
		if _, err := parseWebRoutes(s); err != nil {
			return starlark.String(err.Error())
		}
		return starlark.None
	})
	return policy.Compile("graph.star", graphSource, bindings)
})

func graphCall(ctx context.Context, name string, out any, args ...any) error {
	module, err := graphModule()
	if err != nil {
		return err
	}
	result, err := module.Call(ctx, name, args...)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return policy.Decode(result, out)
}

type graphRecipe struct {
	Recipe
	Function string `json:"function"`
	Provides bool   `json:"providesDomain,omitempty"`
	Fixed    bool   `json:"fixedComputerName,omitempty"`
}

func graphCatalog(catalog map[string]Recipe) map[string]graphRecipe {
	out := make(map[string]graphRecipe, len(catalog))
	for id, r := range catalog {
		out[id] = graphRecipe{r, r.Function, r.ProvidesDomain, r.FixedComputerName}
	}
	return out
}

func validationBindings(catalog map[string]Recipe, check MediaCheck) (starlark.Value, starlark.Value) {
	var media starlark.Value = starlark.None
	if check != nil {
		media = starlark.NewBuiltin("check_media", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
			var id, key, ref string
			if err := starlark.UnpackArgs(b.Name(), a, k, "recipe", &id, "key", &key, "ref", &ref); err != nil {
				return nil, err
			}
			r := catalog[id]
			for _, m := range r.Media {
				if m.Key == key {
					if err := check(r, m, ref); err != nil {
						return starlark.String(err.Error()), nil
					}
					return starlark.None, nil
				}
			}
			return nil, fmt.Errorf("unknown media field %q", key)
		})
	}
	router := starlark.NewBuiltin("check_router", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var v starlark.Value
		if err := starlark.UnpackArgs(b.Name(), a, k, "node", &v); err != nil {
			return nil, err
		}
		var n Node
		if err := policy.Decode(v, &n); err != nil {
			return nil, err
		}
		settings, field, err := routerSettings(n, catalog[n.Recipe])
		var text string
		if err != nil {
			text = err.Error()
		}
		return starlark.Tuple{starlark.String(field), starlark.String(text), starlark.Bool(settings.enabled)}, nil
	})
	return media, router
}
