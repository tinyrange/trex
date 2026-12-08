package befs

import (
	"fmt"

	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/storage"
	"go.starlark.net/starlark"
)

func RebuildBuiltin(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var size int64
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "source", &source, "size?", &size); err != nil {
		return nil, err
	}
	reader, ok := source.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("%s: source must be a file", fn.Name())
	}
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	return Rebuild(resources.Context(), reader, size)
}
