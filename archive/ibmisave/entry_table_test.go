package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestSystemEntryTable(t *testing.T) {
	const saved, address, library, owner, program = 1 << 24, 2 << 24, 3 << 24, 4 << 24, 5 << 24
	be := binary.BigEndian
	source := make([]byte, 2*pageSize)
	be.PutUint16(source[34:], 0x19f9)
	be.PutUint64(source[24:], saved+pageSize)
	be.PutUint32(source[68:], pageSize)
	list := source[pageSize:]
	copy(list, []byte{0xd8, 0xe2, 0xe8, 0xe2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
	name := []byte{0xd8, 0xc1, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}
	copy(list[10:], name)
	list[20] = 0x40
	copy(list[21:], []byte{0xd9, 0xc5, 0xe2, 0xc5, 0xd9, 0xe5, 0xc5, 0xc4, 0x40, 0x40, 0x40})
	copy(list[32:], name)
	list[42] = 0xf1
	src := Object{Name: "QLINMTBL", Type: 0x19f9, Release: 0x4100, TargetRelease: 0x4105, Sections: []Section{{Address: saved, LogicalSize: uint32(len(source)), Data: starfile.NewReader("list", bytes.NewReader(source))}}}
	primary := make([]byte, 0x105b)
	be.PutUint16(primary[34:], 0x201)
	copy(primary[36:], name)
	primary[0x105a] = 0x17
	bindings := map[string]EntryProgram{"QA": {program, starfile.NewReader("program", bytes.NewReader(primary))}}
	data, tags, err := src.SystemEntryTable(bindings, address, library, owner, 17, 18)
	if err != nil {
		t.Fatal(err)
	}
	e := data[pageSize:]
	if len(data) != 2*pageSize || be.Uint64(e) != 0x17800000000000 || be.Uint64(e[8:]) != program+0x23f || !bytes.Equal(e[16:32], make([]byte, 16)) || be.Uint64(e[32:]) != 0x17000000000000 || be.Uint64(e[40:]) != program+0x200 {
		t.Fatalf("entry points %x", e[:48])
	}
	wantTags := make([]byte, 64)
	wantTags[32] = 0xa0
	if !bytes.Equal(tags, wantTags) {
		t.Fatalf("pointer tags %x", tags)
	}
	if _, _, err = src.SystemEntryTable(nil, address, library, owner, 0, 0); err == nil {
		t.Fatal("accepted unresolved program")
	}
	primary[36] = 0xc1
	if _, _, err = src.SystemEntryTable(bindings, address, library, owner, 0, 0); err == nil {
		t.Fatal("accepted mismatched primary")
	}
	primary[36] = 0xd8
	list[42] = 0
	if _, _, err = src.SystemEntryTable(bindings, address, library, owner, 0, 0); err == nil {
		t.Fatal("accepted truncated entry")
	}
}
