package star

import (
	"fmt"

	"github.com/tinyrange/trex/binary/xcoff"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func xcoff64ExecutableBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var entry int64
	var table starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &source, "entry", &entry, "imports", &table); err != nil {
		return nil, err
	}
	if table.Len() > 4096 {
		return nil, fmt.Errorf("%s: TOC import limit", b.Name())
	}
	text, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	imports := make([]xcoff.Import64, table.Len())
	for i := range imports {
		row, ok := table.Index(i).(starlark.Tuple)
		if !ok || (len(row) != 4 && len(row) != 5) {
			return nil, fmt.Errorf("%s: import %d must be a (path, archive, member, symbol[, class]) tuple", b.Name(), i)
		}
		fields := []*string{&imports[i].Path, &imports[i].Archive, &imports[i].Member, &imports[i].Symbol}
		for j, field := range fields {
			value, ok := starlark.AsString(row[j])
			if !ok {
				return nil, fmt.Errorf("%s: import %d field %d must be a string", b.Name(), i, j)
			}
			*field = value
		}
		if len(row) == 5 {
			if err := starlark.AsInt(row[4], &imports[i].StorageClass); err != nil {
				return nil, fmt.Errorf("%s: import %d storage class: %w", b.Name(), i, err)
			}
		}
	}
	output, err := xcoff.Executable64(text, entry, imports)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("xcoff64 executable", output), nil
}
