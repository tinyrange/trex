package starlarkfrontend

import (
	"fmt"
	starvalue "github.com/tinyrange/trex/script/value"

	"go.starlark.net/starlark"
)

// testingNamespace exposes error capture and module introspection to the
// portable Starlark test runner. Test selection, assertions, and reporting stay
// in Starlark so the same suites run from go test and the trex CLI.
func testingNamespace() namespace {
	return namespace{
		name: "testing",
		attrs: starlark.StringDict{
			"attempt": starlark.NewBuiltin("attempt", starvalue.Attempt),
			"module":  starlark.NewBuiltin("module", testingModuleBuiltin),
		},
	}
}

func testingModuleBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var label string
	if err := starlark.UnpackArgs("module", args, kwargs, "label", &label); err != nil {
		return nil, err
	}
	if thread.Load == nil {
		return nil, fmt.Errorf("module: runtime has no module loader")
	}
	globals, err := thread.Load(thread, label)
	if err != nil {
		return nil, err
	}
	result := starlark.NewDict(len(globals))
	for name, value := range globals {
		if err := result.SetKey(starlark.String(name), value); err != nil {
			return nil, err
		}
	}
	return result, nil
}
