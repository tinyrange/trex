package star

import (
	"fmt"

	"github.com/tinyrange/trex/boot/prep"
	"github.com/tinyrange/trex/filesystem/aixjfs"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func aixJFSImage(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var size int
	var logDevice, stamp uint32
	var label string
	var entries *starlark.List
	if err := starlark.UnpackArgs("aix_jfs_image", args, kwargs, "size", &size, "label", &label, "log_device", &logDevice, "timestamp", &stamp, "entries", &entries); err != nil {
		return nil, err
	}
	nodes := make([]aixjfs.Node, entries.Len())
	for i := range nodes {
		fields, ok := entries.Index(i).(starlark.Tuple)
		if !ok {
			return nil, fmt.Errorf("entry %d: expected tuple", i)
		}
		n := &nodes[i]
		var content starlark.Value
		n.Time = stamp
		if err := starlark.UnpackArgs("entry", fields, nil, "path", &n.Path, "mode", &n.Mode, "uid", &n.UID, "gid", &n.GID, "data?", &content, "device?", &n.Device, "hardlink?", &n.Hardlink, "timestamp?", &n.Time); err != nil {
			return nil, err
		}
		if content != nil && content != starlark.None {
			n.Data, ok = content.(storage.Reader)
			if !ok {
				return nil, fmt.Errorf("%s: expected file contents", n.Path)
			}
		}
	}
	b, err := aixjfs.Build(size, label, logDevice, stamp, nodes)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: b}, nil
}

func aixJFSTree(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	var ram bool
	if err := starlark.UnpackArgs("aix_jfs_tree", args, kwargs, "file", &value, "ram_disk?", &ram); err != nil {
		return nil, err
	}
	src, ok := value.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("expected JFS file")
	}
	if ram {
		var err error
		src, err = prep.RAMDisk(src)
		if err != nil {
			return nil, err
		}
	}
	nodes, err := aixjfs.ReadTree(src)
	if err != nil {
		return nil, err
	}
	dict := starlark.NewDict(len(nodes))
	for _, n := range nodes {
		var f starlark.Value = starlark.None
		if n.Data != nil {
			f = starfile.NewReader(n.Path, n.Data)
		}
		r := starfile.NewRecord(starlark.StringDict{"file": f, "mode": starlark.MakeUint(uint(n.Mode)), "uid": starlark.MakeUint(uint(n.UID)), "gid": starlark.MakeUint(uint(n.GID)), "device": starlark.MakeUint(uint(n.Device)), "hardlink": starlark.String(n.Hardlink)})
		if err := dict.SetKey(starlark.String(n.Path), r); err != nil {
			return nil, err
		}
	}
	return dict, nil
}

func aixJFSLog(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var size int
	if err := starlark.UnpackArgs("aix_jfs_log", args, kwargs, "size", &size); err != nil {
		return nil, err
	}
	b, err := aixjfs.Journal(size)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: b}, nil
}
