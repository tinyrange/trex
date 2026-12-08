package lab

import (
	"fmt"
	"slices"
	"testing"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	"go.starlark.net/starlark"
)

func TestBuiltInPCGuests(t *testing.T) {
	recipes := Catalog()
	program := starfrontend.Program{
		Files: recipeFiles{},
		Builtins: starlark.StringDict{
			"lab_phase": starlark.NewBuiltin("lab_phase", func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
				return nil, fmt.Errorf("loading a recipe must not start a guest")
			}),
		},
	}
	for _, id := range []string{"freedos", "kolibrios", "haiku"} {
		t.Run(id, func(t *testing.T) {
			index := slices.IndexFunc(recipes, func(recipe Recipe) bool { return recipe.ID == id })
			if index < 0 {
				t.Fatal("guest is missing from the built-in catalog")
			}
			recipe := recipes[index]
			if recipe.Backend != "cc" {
				t.Fatalf("backend = %q, want cc", recipe.Backend)
			}
			if err := program.ExecModule(t.Context(), "pc_guest.star", fmt.Sprintf("load(%q, %q)", recipe.Module, recipe.Function), 0); err != nil {
				t.Fatal(err)
			}
		})
	}
}
