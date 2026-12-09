package hfs

import (
	"fmt"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func ClassicBuildBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var rows starlark.Iterable
	var label starlark.Bytes = "Untitled"
	var boot starlark.Value = starlark.None
	var options ClassicBuildOptions
	if err := starlark.UnpackArgs("hfs_classic_build", args, kwargs, "entries", &rows, "size", &options.Size,
		"label?", &label, "boot_blocks?", &boot, "blessed_path?", &options.BlessedPath); err != nil {
		return nil, err
	}
	options.Name = []byte(label)
	if boot != starlark.None {
		var err error
		options.BootBlocks, err = buildPayload(boot)
		if err != nil {
			return nil, err
		}
	}
	var entries []ClassicBuildEntry
	it := rows.Iterate()
	defer it.Done()
	var row starlark.Value
	for it.Next(&row) {
		if len(entries) == 100000 {
			return nil, fmt.Errorf("hfs_classic_build: entry limit")
		}
		e, err := classicBuildEntry(row)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	r, err := BuildClassic(entries, options)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("classic HFS volume", r), nil
}

func classicBuildEntry(row starlark.Value) (ClassicBuildEntry, error) {
	var e ClassicBuildEntry
	options := []starlark.Tuple{}
	for _, field := range []string{"path", "entry_type", "name", "finder_info", "flags", "created", "modified", "backup", "data", "resource"} {
		var value starlark.Value
		var err error
		switch fields := row.(type) {
		case *starlark.Dict:
			value, _, err = fields.Get(starlark.String(field))
		case starlark.HasAttrs:
			value, err = fields.Attr(field)
		default:
			return e, fmt.Errorf("hfs_classic_build: expected an HFS entry record or dictionary")
		}
		if err != nil {
			return e, err
		}
		if value != nil && value != starlark.None {
			options = append(options, starlark.Tuple{starlark.String(field), value})
		}
	}
	var name, info starlark.Bytes
	var data, resource starlark.Value = starlark.None, starlark.None
	err := starlark.UnpackArgs("HFS entry", nil, options, "path", &e.Path, "entry_type", &e.Kind, "name", &name,
		"finder_info?", &info, "flags?", &e.Flags, "created?", &e.Created, "modified?", &e.Modified, "backup?", &e.Backup,
		"data?", &data, "resource?", &resource)
	if err != nil {
		return e, err
	}
	e.Name, e.FinderInfo = []byte(name), []byte(info)
	for _, fork := range []struct {
		value starlark.Value
		dst   *starfile.File
	}{{data, &e.Data}, {resource, &e.Resource}} {
		if fork.value != starlark.None {
			r, err := buildPayload(fork.value)
			if err != nil {
				return e, err
			}
			*fork.dst = starfile.NewReader("HFS fork", r)
		}
	}
	return e, nil
}
