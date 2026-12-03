package ibmisave

import (
	"encoding/binary"
)

type catalogIndexPlacement struct {
	file  []byte
	index uint64
}

type sqlStoragePlacement struct {
	storage, data, overflow, allocation, index, checks uint64
	lobTable, lobIndex                                 uint64
	created, updated                                   uint64
	checkPages                                         int
	logicalFile, secondFile                            []byte
	secondIndex                                        uint64
	secondary                                          []catalogIndexPlacement
}

// The binding in the logical description identifies the physical file and
// its installed object type. Its table offset is stored in the description.
func catalogLogicalBoundTo(file []byte, name string, physical uint64) bool {
	if len(file) < pageSize+0x360 || textIdentifier(file[36:46]) != name {
		return false
	}
	d := file[pageSize:]
	binding := uint64(binary.BigEndian.Uint32(d[0x14c:]))
	return binding >= 0x360 && binding+16 <= uint64(len(d)) && binary.BigEndian.Uint64(d[binding+8:]) == physical+0x1910
}
