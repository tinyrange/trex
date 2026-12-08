package fossil

import (
	"fmt"

	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func BuildBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var rows starlark.Iterable
	var size int64
	var config string
	if err := starlark.UnpackArgs("fossil_build", args, kwargs, "entries", &rows, "size", &size, "config?", &config); err != nil {
		return nil, err
	}
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for value := range starlark.Elements(rows) {
		dict, ok := value.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("fossil_build: expected entry dictionary, got %s", value.Type())
		}
		var e Entry
		data := starlark.Value(starlark.None)
		err := starlark.UnpackArgs("fossil entry", nil, dict.Items(), "path", &e.Path, "owner", &e.Owner,
			"group", &e.Group, "mode", &e.Mode, "modified?", &e.Modified, "data?", &data)
		if err != nil {
			return nil, err
		}
		if data != starlark.None {
			if b, ok := data.(starlark.Bytes); ok {
				e.Data = &starfile.Bytes{Data: []byte(b)}
			} else {
				r, ok := data.(storage.Reader)
				if !ok {
					return nil, fmt.Errorf("fossil_build: %s: expected file or bytes", e.Path)
				}
				e.Data = r
			}
		}
		entries = append(entries, e)
	}
	image, err := Build(resources.Context(), entries, size, config)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("Fossil filesystem", image), nil
}
