package star

import (
	"fmt"

	"github.com/tinyrange/trex/boot/prep"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func prepBootImageBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs("prep_boot_image", args, kwargs, "file", &source); err != nil {
		return nil, err
	}
	reader, ok := source.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("prep_boot_image: expected a file")
	}
	b, err := prep.Open(reader)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"image": starfile.NewReader("PReP boot partition", b.Data), "entry": starlark.MakeUint64(uint64(b.Entry)), "start_lba": starlark.MakeUint64(uint64(b.StartLBA))}), nil
}

func aixBootBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var media, fs, save starlark.Value
	var start uint32
	if err := starlark.UnpackArgs("aix_boot", args, kwargs, "source", &media, "filesystem?", &fs, "start_lba?", &start, "savebase?", &save); err != nil {
		return nil, err
	}
	src, ok := media.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("aix_boot: expected boot file")
	}
	b, err := prep.OpenAIXBoot(src)
	if err != nil {
		return nil, err
	}
	if fs == nil {
		return starfile.NewReader("AIX boot RAM disk", b.RAM), nil
	}
	f, ok := fs.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("aix_boot: expected filesystem")
	}
	var data []byte
	if save != nil {
		s, ok := save.(starfile.File)
		if !ok || s.Size() > 128<<10 {
			return nil, fmt.Errorf("aix_boot: invalid customized data")
		}
		data, err = starfile.ReadAll(s)
		if err != nil {
			return nil, err
		}
	}
	img, ipl, err := b.DiskImage(f, start, data)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"image": &starfile.Bytes{Data: img}, "ipl": &starfile.Bytes{Data: ipl}}), nil
}

func aixSaveBase(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var tables [5]*starlark.List
	if err := starlark.UnpackArgs("aix_savebase", args, kwargs, "devices", &tables[0], "attributes", &tables[1], "dependencies", &tables[2], "vpd", &tables[3], "drivers", &tables[4]); err != nil {
		return nil, err
	}
	var classes [5][][]string
	for c, table := range tables {
		for i := 0; i < table.Len(); i++ {
			r, ok := table.Index(i).(starlark.Indexable)
			if !ok {
				return nil, fmt.Errorf("savebase: expected a row at %d", i)
			}
			fields := make([]string, r.Len())
			for j := range fields {
				var ok bool
				fields[j], ok = starlark.AsString(r.Index(j))
				if !ok {
					return nil, fmt.Errorf("savebase: expected a string at field %d", j)
				}
			}
			classes[c] = append(classes[c], fields)
		}
	}
	data, err := prep.SaveBase(classes)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: data}, nil
}
