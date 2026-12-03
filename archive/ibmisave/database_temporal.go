package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// The V5R4 SQL runtime supplies a directory of default attribute records.
// The installed member records retain the original slot boundaries. Their
// logical lengths and nested attribute lengths are filled in by the restore.
func sqlMemberDefaults(src []byte) ([]byte, error) {
	be := binary.BigEndian
	if len(src) < 20 || len(src) > 1<<20 || be.Uint32(src) != uint32(len(src)) {
		return nil, fmt.Errorf("ibmi save: invalid SQL default table size")
	}
	n := int(be.Uint16(src[4:]))
	if n == 0 || n > (len(src)-16)/4 || be.Uint32(src[16:]) != uint32(16+4*n) {
		return nil, fmt.Errorf("ibmi save: invalid SQL default directory")
	}
	data := bytes.Clone(src)
	for i := range n {
		start := be.Uint32(data[16+4*i:])
		end := uint32(len(data))
		if i+1 < n {
			end = be.Uint32(data[20+4*i:])
		}
		if end > uint32(len(data)) || start > end || end-start < 26 {
			return nil, fmt.Errorf("ibmi save: invalid SQL default slot")
		}
		row := data[start:end]
		if be.Uint16(row) != 0 || be.Uint16(row[24:]) != 0 {
			return nil, fmt.Errorf("ibmi save: expected unbound SQL default lengths")
		}
		switch {
		case len(row) == 116 && be.Uint16(row[16:]) == 0x76c:
			be.PutUint16(row, 116)
			be.PutUint16(row[24:], 82)
		case len(row) == 64 && be.Uint32(row[16:]) == 0:
			be.PutUint16(row, 36)
			be.PutUint16(row[24:], 34)
		default:
			return nil, fmt.Errorf("ibmi save: unknown SQL default layout")
		}
	}
	return data, nil
}
