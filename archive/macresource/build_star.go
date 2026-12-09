package macresource

import (
	"fmt"
	"math"
	"strings"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func BuildBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var rows starlark.Iterable
	var fork Fork
	if err := starlark.UnpackArgs("mac_resource_build", args, kwargs, "entries", &rows, "attributes?", &fork.Attributes); err != nil {
		return nil, err
	}
	it := rows.Iterate()
	defer it.Done()
	var row starlark.Value
	for it.Next(&row) {
		if len(fork.Entries) == math.MaxUint16/12 {
			return nil, fmt.Errorf("mac_resource_build: resource map entry limit exceeded")
		}
		var fields []starlark.Tuple
		for _, key := range []string{"resource_type", "id", "name", "attributes", "stored_data"} {
			var value starlark.Value
			var err error
			switch r := row.(type) {
			case *starlark.Dict:
				value, _, err = r.Get(starlark.String(key))
			case starlark.HasAttrs:
				value, err = r.Attr(key)
			default:
				return nil, fmt.Errorf("mac_resource_build: expected a resource record or dictionary")
			}
			if err != nil {
				return nil, err
			}
			if value != nil && value != starlark.None {
				fields = append(fields, starlark.Tuple{starlark.String(key), value})
			}
		}
		var entry Entry
		var code starlark.Bytes
		var name starlark.Value = starlark.None
		var data starlark.Value
		if err := starlark.UnpackArgs("resource", nil, fields, "resource_type", &code, "id", &entry.ID,
			"stored_data", &data, "name?", &name, "attributes?", &entry.Attributes); err != nil {
			return nil, err
		}
		if len(code) != 4 {
			return nil, fmt.Errorf("mac_resource_build: resource type must be four bytes")
		}
		copy(entry.Type[:], string(code))
		if name != starlark.None {
			raw, ok := name.(starlark.Bytes)
			if !ok {
				return nil, fmt.Errorf("mac_resource_build: resource name must be bytes")
			}
			entry.Name = []byte(raw)
		}
		var ok bool
		switch d := data.(type) {
		case starlark.Bytes:
			entry.StoredData = starfile.NewReader("resource payload", strings.NewReader(string(d)))
		default:
			entry.StoredData, ok = data.(starfile.File)
			if !ok {
				return nil, fmt.Errorf("mac_resource_build: expected stored_data as bytes or file")
			}
		}
		fork.Entries = append(fork.Entries, entry)
	}
	file, err := Build(&fork)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("classic Macintosh resource fork", file), nil
}
