// Package sunlabel encodes the 512-byte Sun workstation disk label.
package sunlabel

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"go.starlark.net/starlark"
)

type Partition struct {
	Cylinder, Sectors uint32
}

func Encode(name string, cylinders, heads, sectors uint16, parts [8]Partition) ([512]byte, error) {
	return encode(binary.BigEndian, name, cylinders, heads, sectors, parts)
}

func encode(order binary.ByteOrder, name string, cylinders, heads, sectors uint16, parts [8]Partition) ([512]byte, error) {
	var label [512]byte
	total := uint64(cylinders) * uint64(heads) * uint64(sectors)
	if len(name) > 127 || strings.IndexByte(name, 0) >= 0 || total == 0 || total > math.MaxUint32 {
		return label, fmt.Errorf("sunlabel: invalid label name or geometry")
	}
	copy(label[:128], name)
	order.PutUint16(label[430:], 1) // interleave
	order.PutUint16(label[432:], cylinders)
	order.PutUint16(label[436:], heads)
	order.PutUint16(label[438:], sectors)
	for i, p := range parts {
		if uint64(p.Cylinder)*uint64(heads)*uint64(sectors)+uint64(p.Sectors) > total {
			return [512]byte{}, fmt.Errorf("sunlabel: partition %c exceeds geometry", 'a'+i)
		}
		order.PutUint32(label[444+8*i:], p.Cylinder)
		order.PutUint32(label[448+8*i:], p.Sectors)
	}
	order.PutUint16(label[508:], 0xdabe)
	var sum uint16
	for i := 0; i < 510; i += 2 {
		sum ^= order.Uint16(label[i:])
	}
	order.PutUint16(label[510:], sum)
	return label, nil
}

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	little := false
	var cylinders, heads, sectors uint16
	var entries starlark.Iterable
	if err := starlark.UnpackArgs("sun_label", args, kwargs, "name", &name, "cylinders", &cylinders, "heads", &heads, "sectors", &sectors, "partitions", &entries, "little_endian?", &little); err != nil {
		return nil, err
	}
	var parts [8]Partition
	var assigned [8]bool
	for entry := range starlark.Elements(entries) {
		tuple, ok := entry.(starlark.Tuple)
		if !ok || len(tuple) != 3 {
			return nil, fmt.Errorf("sun_label: expected (index, cylinder, sectors)")
		}
		var index uint8
		if err := starlark.AsInt(tuple[0], &index); err != nil {
			return nil, err
		}
		if index >= 8 || assigned[index] {
			return nil, fmt.Errorf("sun_label: invalid or repeated partition %d", index)
		}
		if err := starlark.AsInt(tuple[1], &parts[index].Cylinder); err != nil {
			return nil, err
		}
		if err := starlark.AsInt(tuple[2], &parts[index].Sectors); err != nil {
			return nil, err
		}
		assigned[index] = true
	}
	var order binary.ByteOrder = binary.BigEndian
	if little {
		order = binary.LittleEndian
	}
	label, err := encode(order, name, cylinders, heads, sectors, parts)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(label[:]), nil
}
