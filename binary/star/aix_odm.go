package star

import (
	"fmt"
	"maps"
	"slices"

	"github.com/tinyrange/trex/binary/terminfo"
	"github.com/tinyrange/trex/filesystem/aixodm"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func aixODMAppend(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var base starfile.File
	var vc starlark.Value
	var rows *starlark.List
	if err := starlark.UnpackArgs("aix_odm_append", args, kwargs, "class", &base, "collection", &vc, "objects", &rows); err != nil {
		return nil, err
	}
	read := func(f starfile.File) ([]byte, error) {
		if f.Size() > 64<<20 {
			return nil, fmt.Errorf("ODM input too large")
		}
		return starfile.ReadAll(f)
	}
	b, err := read(base)
	if err != nil {
		return nil, err
	}
	var v []byte
	if vc != starlark.None {
		f, ok := vc.(starfile.File)
		if !ok {
			return nil, fmt.Errorf("expected a collection file")
		}
		v, err = read(f)
		if err != nil {
			return nil, err
		}
	}
	objects := make([]map[string]string, rows.Len())
	for i := range objects {
		d, ok := rows.Index(i).(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("expected ODM object")
		}
		fields := map[string]string{}
		for _, kv := range d.Items() {
			k, ok := starlark.AsString(kv[0])
			v, ok2 := starlark.AsString(kv[1])
			if !ok || !ok2 {
				return nil, fmt.Errorf("expected string fields")
			}
			fields[k] = v
		}
		objects[i] = fields
	}
	out, pool, err := aixodm.Append(b, v, objects)
	if err != nil {
		return nil, err
	}
	return starlark.Tuple{&starfile.Bytes{Data: out}, &starfile.Bytes{Data: pool}}, nil
}

func aixStanzas(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var f starfile.File
	if err := starlark.UnpackArgs("aix_stanzas", args, kwargs, "file", &f); err != nil {
		return nil, err
	}
	if f.Size() > 64<<20 {
		return nil, fmt.Errorf("stanza input too large")
	}
	b, err := starfile.ReadAll(f)
	if err != nil {
		return nil, err
	}
	tables, err := aixodm.Stanzas(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f, err)
	}
	out := starlark.NewDict(len(tables))
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		list := starlark.NewList(nil)
		for _, row := range tables[name] {
			d := starlark.NewDict(len(row))
			for _, k := range slices.Sorted(maps.Keys(row)) {
				if err := d.SetKey(starlark.String(k), starlark.String(row[k])); err != nil {
					return nil, err
				}
			}
			if err := list.Append(d); err != nil {
				return nil, err
			}
		}
		if err := out.SetKey(starlark.String(name), list); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func aixLPPIDs(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var f starfile.File
	var count int
	if err := starlark.UnpackArgs("aix_lpp_ids", args, kwargs, "class", &f, "count", &count); err != nil {
		return nil, err
	}
	if f.Size() > 64<<20 {
		return nil, fmt.Errorf("LPP class too large")
	}
	b, err := starfile.ReadAll(f)
	if err != nil {
		return nil, err
	}
	b, id, err := aixodm.ReserveLPPIDs(b, count)
	if err != nil {
		return nil, err
	}
	return starlark.Tuple{&starfile.Bytes{Data: b}, starlark.MakeInt(id)}, nil
}

func aixTerminfo(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var tic starfile.File
	var list *starlark.List
	if err := starlark.UnpackArgs("aix_terminfo", args, kwargs, "tic", &tic, "sources", &list); err != nil {
		return nil, err
	}
	layout, err := terminfo.AIXLayout(tic)
	if err != nil {
		return nil, err
	}
	sources := make([]string, list.Len())
	for i := range sources {
		f, ok := list.Index(i).(starfile.File)
		if !ok || f.Size() > 16<<20 {
			return nil, fmt.Errorf("invalid terminal source")
		}
		b, err := starfile.ReadAll(f)
		if err != nil {
			return nil, err
		}
		sources[i] = string(b)
	}
	entries, err := terminfo.Compile(layout, sources)
	if err != nil {
		return nil, err
	}
	out := starlark.NewDict(len(entries))
	for _, e := range entries {
		names := make(starlark.Tuple, len(e.Names))
		for i, s := range e.Names {
			names[i] = starlark.String(s)
		}
		if err := out.SetKey(names, &starfile.Bytes{Data: e.Data}); err != nil {
			return nil, err
		}
	}
	return out, nil
}
