package ods2

import (
	"bytes"
	"fmt"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

type starFile struct{ *File }

func (*starFile) String() string                             { return "<ods2 file>" }
func (*starFile) Type() string                               { return "file" }
func (*starFile) Freeze()                                    {}
func (*starFile) Truth() starlark.Bool                       { return starlark.True }
func (*starFile) Hash() (uint32, error)                      { return 0, fmt.Errorf("unhashable: file") }
func (f *starFile) Attr(name string) (starlark.Value, error) { return starfile.Attr(f, name), nil }
func (*starFile) AttrNames() []string                        { return starfile.AttrNames() }

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	maximum, depth := 1000000, 64
	if err := starlark.UnpackArgs("ods2", args, kwargs, "file", &value, "maximum_entries?", &maximum, "maximum_depth?", &depth); err != nil {
		return nil, err
	}
	f, ok := value.(starfile.File)
	if !ok {
		return nil, fmt.Errorf("ods2: expected file")
	}
	v, err := Open(f)
	if err != nil {
		return nil, err
	}
	rows, err := v.Walk(maximum, depth)
	if err != nil {
		return nil, err
	}
	entries, paths := []starlark.Value{}, []starlark.Value{}
	index := map[string]starlark.Value{}
	for _, e := range rows {
		kind := "file"
		if e.Directory {
			kind = "directory"
		}
		extents := make(starlark.Tuple, len(e.Header.Extents))
		for i, ex := range e.Header.Extents {
			extents[i] = starlark.Tuple{starlark.MakeUint(uint(ex.LBN)), starlark.MakeUint(uint(ex.Blocks))}
		}
		r := starfile.NewRecord(starlark.StringDict{
			"extents": extents, "path": starlark.String(e.Path), "name": starlark.Bytes(e.Name), "version": starlark.MakeUint(uint(e.Version)),
			"entry_type": starlark.String(kind), "directory_link": starlark.Bool(e.DirectoryLink),
			"file_number": starlark.MakeUint(uint(e.Header.ID.Number)), "sequence": starlark.MakeUint(uint(e.Header.ID.Sequence)),
			"header": starlark.Bytes(e.Header.Raw), "record_attributes": starlark.Bytes(e.Header.RecordAttributes),
			"characteristics": starlark.MakeUint(uint(e.Header.Characteristics)), "size": starlark.MakeInt64(e.Data.Size()), "data": &starFile{e.Data},
		})
		entries = append(entries, r)
		paths = append(paths, starlark.String(e.Path))
		index[e.Path] = r
	}
	find := starlark.NewBuiltin("ods2.find", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var path string
		if err := starlark.UnpackArgs("find", args, kwargs, "path", &path); err != nil {
			return nil, err
		}
		if v := index[path]; v != nil {
			return v, nil
		}
		return starlark.None, nil
	})
	withLabel := starlark.NewBuiltin("ods2.with_label", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var label string
		if err := starlark.UnpackArgs("with_label", args, kwargs, "label", &label); err != nil {
			return nil, err
		}
		if len(label) < 1 || len(label) > 12 {
			return nil, fmt.Errorf("ODS-2 label requires 1..12 characters")
		}
		for _, c := range label {
			if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '-') {
				return nil, fmt.Errorf("invalid ODS-2 volume label")
			}
		}
		var src storage.Reader = f
		for _, lbn := range []uint32{1, v.Home.AlternateHome} {
			home, err := ReadHome(f, lbn)
			if err != nil {
				return nil, err
			}
			b := home.Raw
			copy(b[472:484], bytes.Repeat([]byte{' '}, 12))
			copy(b[472:], label)
			finishBlock(b)
			off := int64(lbn) * 512
			src, err = storage.Compose(storage.Range{Source: src, Length: off}, storage.Range{Source: bytes.NewReader(b), Length: 512}, storage.Range{Source: src, Offset: off + 512, Length: src.Size() - off - 512})
			if err != nil {
				return nil, err
			}
		}
		return starfile.NewReader(label, src), nil
	})
	return starfile.NewRecord(starlark.StringDict{"with_label": withLabel, "entries": starlark.NewList(entries), "files": starlark.NewList(paths), "find": find, "home": starlark.Bytes(v.Home.Raw), "volume_name": starlark.Bytes(v.Home.VolumeName)}), nil
}

func RestoreBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var sectors, tracks, cylinders uint32
	var fixed *starlark.List
	if err := starlark.UnpackArgs("ods2_restore_image", args, kwargs, "saveset", &source, "sectors", &sectors, "tracks", &tracks, "cylinders", &cylinders, "fixed_files?", &fixed); err != nil {
		return nil, err
	}
	f, ok := source.(starfile.File)
	if !ok {
		return nil, fmt.Errorf("expected image saveset file")
	}
	var additions []FixedRecordFile
	if fixed != nil {
		for i := 0; i < fixed.Len(); i++ {
			row, ok := fixed.Index(i).(starlark.Tuple)
			if !ok {
				return nil, fmt.Errorf("fixed_files: expected (parent, name, record_size, data)")
			}
			var file FixedRecordFile
			var data starlark.Bytes
			if err := starlark.UnpackPositionalArgs("fixed_files", row, nil, 4, &file.Parent, &file.Name, &file.RecordSize, &data); err != nil {
				return nil, err
			}
			file.Data = []byte(data)
			additions = append(additions, file)
		}
	}
	disk, err := RestoreImage(f, sectors, tracks, cylinders, additions...)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Name: "restored ODS-2 volume", Data: disk}, nil
}
