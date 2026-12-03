package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestLibraryFixIndex(t *testing.T) {
	const address, space, owner = 1 << 24, 2 << 24, 3 << 24
	be := binary.BigEndian
	data := make([]byte, 4096)
	be.PutUint32(data, uint32(len(data)))
	withDef := bytes.Repeat([]byte{0xf1}, 104)
	withoutDef := bytes.Repeat([]byte{0xf2}, 104)
	clear(withoutDef[93:97])
	main, aux, err := LibraryFixIndex(bytes.Repeat([]byte{0x40}, 30), []byte("1234567890"), address, space, owner, 123, []FixRecord{
		{Row: withoutDef}, {Row: withDef, Definition: data},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := make([]byte, main.Size())
	a := make([]byte, aux.Size())
	if _, err = main.ReadAt(m, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = aux.ReadAt(a, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := FixedIndexRows(m, address, 0x400, 104)
	if err != nil || len(rows) != 2 {
		t.Fatalf("fix index row count: %d, %v", len(rows), err)
	}
	loc := be.Uint32(rows[0][93:])
	b := a[PageBytes:]
	if loc != 0x73 || !bytes.Equal(b[loc:loc+4096], data) || b[loc-9] != 0xc1 || be.Uint32(b[loc-4:]) != 0x61 || be.Uint64(b[0x38:]) != address+0xeff || !bytes.Equal(rows[1], withoutDef) {
		t.Fatal("incorrect heap locator, block chain, or row order")
	}
	// The decoder must reject a routing cycle in the saved distribution tree.
	root := int(be.Uint64(m[0x480:]) - address)
	m[root] = 0xc0
	be.PutUint16(m[root+1:], uint16(root>>8))
	if _, err = FixedIndexRows(m, address, 0x400, 104); err == nil {
		t.Fatal("accepted cyclic index")
	}
}
