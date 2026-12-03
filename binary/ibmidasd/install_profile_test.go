package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestProfileInsertBuffer(t *testing.T) {
	owner := uint64(0x0a2eb57715000000)
	owned := []byte{1, 0x0a, 0x2e, 0xb5, 0x77, 0x15, 0, 0x08, 0x01, 0, 0, 0, 0, 0, 0, 0}
	grant := []byte{3, 0x0a, 0x2e, 0xb5, 0x77, 0x15, 0, 0xf7, 0x48, 0xc2, 0x5f, 0x7a, 0, 0, 0, 0}
	r, err := ProfileInsertBuffer(owner, [][]byte{owned, grant})
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, r.Size())
	if _, err = r.ReadAt(b, 0); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(b) != 0x001c000803b000a4 || binary.BigEndian.Uint64(b[8:]) != owner ||
		binary.BigEndian.Uint16(b[0x208:]) != 7 || binary.BigEndian.Uint16(b[0x222:]) != 13 ||
		!bytes.Equal(b[0x20a:0x21a], owned) || !bytes.Equal(b[0x224:0x234], grant) || b[0x234] != 0xff {
		t.Fatal("incorrect ownership insert buffer")
	}
	if _, err = ProfileInsertBuffer(owner, [][]byte{{3}}); err == nil {
		t.Fatal("accepted short profile row")
	}
	if _, err = ProfileInsertBuffer(owner, make([][]byte, 138)); err == nil {
		t.Fatal("accepted more rows than the page can hold")
	}
}
