package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// newFilingProfile constructs the DIA profile of a newly created folder or
// shell-document copy. Each group and property is length-prefixed. The table
// after the root contains the six-byte group/property key and the offset
// of each property's length field, relative to the start of the root.
func newFilingProfile(source []byte, calendar uint64, node, description []byte, folder bool) ([]byte, error) {
	be := binary.BigEndian
	record := func(raw []byte) ([]byte, bool) {
		if len(raw) < 5 {
			return nil, false
		}
		n := int(be.Uint16(raw))
		if n < 5 || n > len(raw) {
			return nil, false
		}
		return raw[:n], true
	}
	root, ok := record(source)
	if !ok || !bytes.Equal(root[2:5], []byte{0xca, 3, 1}) || calendar == 0 || len(node) == 0 || len(node) > 8 || len(description) > 44 {
		return nil, fmt.Errorf("ibmi save: invalid filing profile")
	}
	var stamp [8]byte
	be.PutUint64(stamp[:], calendar)
	encoded := bytes.Clone(root[:5])
	var index []byte
	fieldsSeen := map[uint32]bool{}
	for groups := root[5:]; len(groups) > 0; {
		group, ok := record(groups)
		if !ok || group[2] != 0xca || group[4] != 1 {
			return nil, fmt.Errorf("ibmi save: malformed DIA group")
		}
		groupStart := len(encoded)
		encoded = append(encoded, group[:5]...)
		var fields [][]byte
		for rest := group[5:]; len(rest) > 0; {
			f, ok := record(rest)
			if !ok || f[2] != 0xc7 {
				return nil, fmt.Errorf("ibmi save: malformed DIA property")
			}
			rest = rest[len(f):]
			key := uint32(group[3])<<16 | uint32(be.Uint16(f[3:]))
			if fieldsSeen[key] {
				return nil, fmt.Errorf("ibmi save: duplicate DIA property %#x", key)
			}
			fieldsSeen[key] = true
			switch key {
			case 0x042041:
				f = append(bytes.Clone(f[:5]), 10, 1)
				f = append(f, stamp[:]...)
				f = append(f, byte(len(node)+2), 2)
				f = append(f, node...)
			case 0x040801, 0x040701:
				if key == 0x040801 || folder {
					f = append(bytes.Clone(f[:5]), stamp[:6]...)
				}
			case 0x040041:
				if folder {
					if len(f) < 13 || f[12] != 2 {
						return nil, fmt.Errorf("ibmi save: invalid DIA folder description")
					}
					f = append(bytes.Clone(f[:11]), byte(len(description)+2), 2)
					f = append(f, description...)
				}
			case 0x054001:
				f = append(bytes.Clone(f[:5]), stamp[:]...)
			}
			fields = append(fields, f)
		}
		// A shell copy files the description immediately after its class.
		if !folder && group[3] == 4 {
			for i, f := range fields {
				if i > 1 && be.Uint16(f[3:]) == 0x0041 {
					copy(fields[2:i+1], fields[1:i])
					fields[1] = f
					break
				}
			}
		}
		for _, field := range fields {
			index = append(index, group[2:5]...)
			index = append(index, field[2:5]...)
			index = be.AppendUint16(index, uint16(len(encoded)))
			encoded = be.AppendUint16(encoded, uint16(len(field)))
			encoded = append(encoded, field[2:]...)
		}
		be.PutUint16(encoded[groupStart:], uint16(len(encoded)-groupStart))
		groups = groups[len(group):]
	}
	for _, key := range []uint32{0x042041, 0x040801, 0x040701, 0x040041, 0x054001} {
		if !fieldsSeen[key] {
			return nil, fmt.Errorf("ibmi save: missing DIA filing property %#x", key)
		}
	}
	if len(encoded)+2+len(index) > 512 {
		return nil, fmt.Errorf("ibmi save: generated DIA profile exceeds its section")
	}
	be.PutUint16(encoded, uint16(len(encoded)))
	encoded = be.AppendUint16(encoded, uint16(len(index)/8))
	return append(encoded, index...), nil
}
