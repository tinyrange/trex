package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestRS540LibraryName(t *testing.T) {
	const address = uint64(0x30565939fa000000)
	pnl := []byte{0xd7, 0xd5, 0xd3, 0xe3, 0xc5, 0xe2, 0xe3}
	name := append(bytes.Clone(pnl), bytes.Repeat([]byte{0x40}, 23)...)
	row, err := LibraryEntry(0x0201, name, address)
	if err != nil || hex.EncodeToString(row) != "0201d7d5d3e3c5e2e3401730565939fa00" {
		t.Fatalf("library entry %x: %v", row, err)
	}
	interior := append([]byte{0xa1, 0x40, 0x40, 0x81}, bytes.Repeat([]byte{0x40}, 26)...)
	other, err := LibraryEntry(0xd50, interior, address)
	if err != nil || !bytes.Equal(other[2:8], []byte{0xa1, 0x40, 0xfe, 0x81, 0x40, 26}) {
		t.Fatalf("embedded blank run: %x %v", other, err)
	}
	const library = uint64(0x3b6778ee92000000)
	ix, err := NewLibraryIndex(library, 5, [][]byte{other, row})
	if err != nil {
		t.Fatal(err)
	}
	control := make([]byte, ix.Control.Size())
	if _, err := ix.Control.ReadAt(control, 0); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(control[0x18:]) != 2 || binary.BigEndian.Uint64(control[0x80:]) != library+PageBytes ||
		binary.BigEndian.Uint64(control[0xa8:]) != library+2*PageBytes || ix.Nodes.Size() != PageBytes {
		t.Fatal("invalid library index geometry")
	}
	if flags := binary.BigEndian.Uint32(control[0xa0:]); flags != 0x800 {
		t.Fatalf("library allocation control flags %#x", flags)
	}
	if _, err := NewLibraryIndex(library, 5, [][]byte{row, row}); err == nil {
		t.Fatal("accepted duplicate library name")
	}
	bad := bytes.Clone(other)
	bad[4] = 2
	if _, err := NewLibraryIndex(library, 5, [][]byte{bad}); err == nil {
		t.Fatal("accepted trailing blank count within an internal name")
	}
}
