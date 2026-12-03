// Solaris x86 places its 16-slice VTOC one sector after the fdisk partition
// boot record. Slice addresses count sectors from the fdisk partition start.
package sunlabel

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"go.starlark.net/starlark"
)

type Slice struct {
	Tag, Flags     uint16
	Start, Sectors uint32
}

func EncodeVTOC16(name string, cylinders, heads, sectors uint16, slices [16]Slice) ([512]byte, error) {
	var out [512]byte
	total := uint64(cylinders) * uint64(heads) * uint64(sectors)
	if total == 0 || total > math.MaxUint32 || strings.IndexByte(name, 0) >= 0 || len(name) > 127 {
		return out, fmt.Errorf("solaris VTOC: invalid name or geometry")
	}
	le := binary.LittleEndian
	le.PutUint32(out[12:], 0x600ddeee)
	le.PutUint32(out[16:], 1)
	le.PutUint16(out[28:], 512)
	le.PutUint16(out[30:], 16)
	for i, s := range slices {
		if uint64(s.Start)+uint64(s.Sectors) > total {
			return [512]byte{}, fmt.Errorf("solaris VTOC: slice %d exceeds geometry", i)
		}
		b := out[72+i*12:]
		le.PutUint16(b, s.Tag)
		le.PutUint16(b[2:], s.Flags)
		le.PutUint32(b[4:], s.Start)
		le.PutUint32(b[8:], s.Sectors)
	}
	copy(out[328:456], name)
	le.PutUint32(out[456:], uint32(cylinders))
	le.PutUint32(out[460:], uint32(cylinders))
	le.PutUint32(out[468:], uint32(heads))
	le.PutUint32(out[472:], uint32(sectors))
	le.PutUint16(out[508:], 0xdabe)
	var sum uint16
	for i := 0; i < 510; i += 2 {
		sum ^= le.Uint16(out[i:])
	}
	le.PutUint16(out[510:], sum)
	return out, nil
}

func VTOC16Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	var cylinders, heads, sectors uint16
	var entries starlark.Iterable
	if err := starlark.UnpackArgs("solaris_vtoc16", args, kwargs, "name", &name, "cylinders", &cylinders, "heads", &heads, "sectors", &sectors, "slices", &entries); err != nil {
		return nil, err
	}
	var slices [16]Slice
	var assigned [16]bool
	for v := range starlark.Elements(entries) {
		entry, ok := v.(starlark.Tuple)
		if !ok || len(entry) != 5 {
			return nil, fmt.Errorf("solaris_vtoc16: expected (index, tag, flags, start, sectors)")
		}
		var index uint8
		if err := starlark.AsInt(entry[0], &index); err != nil {
			return nil, err
		}
		if index >= 16 || assigned[index] {
			return nil, fmt.Errorf("solaris_vtoc16: invalid or repeated slice %d", index)
		}
		s := &slices[index]
		for i, field := range []any{&s.Tag, &s.Flags, &s.Start, &s.Sectors} {
			if err := starlark.AsInt(entry[i+1], field); err != nil {
				return nil, err
			}
		}
		assigned[index] = true
	}
	label, err := EncodeVTOC16(name, cylinders, heads, sectors, slices)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(label[:]), nil
}
