package svr4pkg

import (
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var file starfile.File
	if err := starlark.UnpackArgs("svr4_pkgmap", args, kwargs, "file", &file); err != nil {
		return nil, err
	}
	entries, err := Read(file)
	if err != nil {
		return nil, err
	}
	values := make([]starlark.Value, 0, len(entries))
	for _, e := range entries {
		values = append(values, starfile.NewRecord(starlark.StringDict{
			"part": starlark.MakeInt(e.Part), "type": starlark.String(e.Type), "install_class": starlark.String(e.Class),
			"path": starlark.String(e.Path), "target": starlark.String(e.Target), "mode": starlark.String(e.Mode),
			"owner": starlark.String(e.Owner), "group": starlark.String(e.Group), "major": starlark.String(e.Major),
			"minor": starlark.String(e.Minor), "size": starlark.String(e.Size), "checksum": starlark.String(e.Checksum), "mtime": starlark.String(e.Mtime),
		}))
	}
	return starlark.NewList(values), nil
}
