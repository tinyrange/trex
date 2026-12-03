package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestEmptySQLLOBAllocator(t *testing.T) {
	const storage, index = 7 << 24, 11 << 24
	table, access, err := EmptySQLLOBAllocator(storage, index)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if be.Uint64(table[8:]) != storage || len(table) != PageBytes || !bytes.Equal(table[32:], make([]byte, PageBytes-32)) {
		t.Fatal("invalid empty descriptor table")
	}
	root := int(be.Uint64(access[0x280:]) - index)
	slots := decodedRadixRows(access, root)
	if len(slots) != (len(table)-32)/12 || uint64(len(slots)) != be.Uint64(access[0x218:]) {
		t.Fatalf("unexpected number of free slots: %d", len(slots))
	}
	for i, slot := range slots {
		ref := 32 + 12*i
		if len(slot) != 14 || !bytes.Equal(slot[:12], table[ref:ref+12]) || int(be.Uint16(slot[12:])) != ref {
			t.Fatalf("wrong descriptor or offset for free slot %d: %x", i, slot)
		}
	}
}
