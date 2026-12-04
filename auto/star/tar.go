package star

import (
	"fmt"

	tararchive "github.com/tinyrange/trex/archive/tar"
	"github.com/tinyrange/trex/auto"
	"github.com/tinyrange/trex/storage"
	"go.starlark.net/starlark"
)

func TarStreamBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var input starlark.Value
	options := auto.Options{MaxEntries: 100000}
	if err := starlark.UnpackArgs("tar_stream", args, kwargs, "file", &input, "maximum_entries?", &options.MaxEntries); err != nil {
		return nil, err
	}
	source, ok := input.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("tar_stream: expected file, got %s", input.Type())
	}
	view, err := tararchive.OpenStream(source, options.MaxEntries)
	if err != nil {
		return nil, err
	}
	return &Value{Node: auto.FromView(view, "tar", options)}, nil
}
