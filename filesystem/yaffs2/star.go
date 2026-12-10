package yaffs2

import (
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// Builtin returns ordinary Unix entry dictionaries accepted by ext4_build.
func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var file starlark.Value
	limit := 100000
	if err := starlark.UnpackArgs("yaffs2_factory", args, kwargs, "file", &file, "maximum_entries?", &limit); err != nil {
		return nil, err
	}
	source, ok := file.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("yaffs2_factory: expected a file")
	}
	entries, err := ReadFactory(source, limit)
	if err != nil {
		return nil, err
	}
	out := make([]starlark.Value, 0, len(entries))
	for _, e := range entries {
		fields := starlark.StringDict{
			"path":  starlark.String(e.Path),
			"mode":  starlark.MakeUint(uint(e.Mode)),
			"uid":   starlark.MakeUint(uint(e.UID)),
			"gid":   starlark.MakeUint(uint(e.GID)),
			"mtime": starlark.MakeUint(uint(e.Mtime)),
		}
		if e.Data != nil {
			fields["data"] = starfile.NewReader(e.Path, e.Data)
		}
		if e.Target != "" {
			fields["target"] = starlark.String(e.Target)
		}
		if e.Hardlink {
			fields["hardlink"] = starlark.True
		}
		if e.Major != 0 || e.Minor != 0 {
			fields["major"] = starlark.MakeUint64(uint64(e.Major))
			fields["minor"] = starlark.MakeUint64(uint64(e.Minor))
		}
		d := starlark.NewDict(len(fields))
		for _, k := range fields.Keys() {
			if err := d.SetKey(starlark.String(k), fields[k]); err != nil {
				return nil, err
			}
		}
		out = append(out, d)
	}
	return starlark.NewList(out), nil
}
