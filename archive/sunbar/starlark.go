package sunbar

import (
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var sources starlark.Iterable
	maximum := int64(256 << 20)
	if err := starlark.UnpackArgs("sun_bar", args, kwargs, "volumes", &sources, "maximum_decoded_bytes?", &maximum); err != nil {
		return nil, err
	}
	iter := sources.Iterate()
	defer iter.Done()
	var v starlark.Value
	var volumes []storage.Reader
	for iter.Next(&v) {
		f, ok := v.(storage.Reader)
		if !ok {
			return nil, fmt.Errorf("bar: expected file, got %s", v.Type())
		}
		volumes = append(volumes, f)
	}
	entries, err := Read(volumes, maximum)
	if err != nil {
		return nil, err
	}
	values := make([]starlark.Value, 0, len(entries))
	for _, e := range entries {
		data := starlark.Value(starlark.None)
		if e.Data != nil {
			data = starfile.NewReader(e.Path, e.Data)
		}
		values = append(values, starfile.NewRecord(starlark.StringDict{
			"path": starlark.String(e.Path), "target": starlark.String(e.Target), "mode": starlark.MakeUint64(uint64(e.Mode)),
			"uid": starlark.MakeUint64(uint64(e.UID)), "gid": starlark.MakeUint64(uint64(e.GID)), "mtime": starlark.MakeUint64(uint64(e.Modified)),
			"device": starlark.MakeUint64(uint64(e.Device)), "hardlink": starlark.Bool(e.Hardlink), "data": data,
		}))
	}
	return starlark.NewList(values), nil
}
