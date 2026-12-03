package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestJournalSubjectBinding(t *testing.T) {
	h := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint16(h[34:], 0x0b90)
	be.PutUint32(h[0xa2:], 0xff1c0000)
	got, err := BindJournalSubject(bytes.NewReader(h), 0x0249ade278000000, 34)
	if err != nil {
		t.Fatal(err)
	}
	if be.Uint64(got[0x88:]) != 0x0249ade278000c00 || be.Uint64(got[0x98:]) != 0x0020000249ade278 ||
		be.Uint16(got[0xa0:]) != 34 || be.Uint32(got[0xa2:]) != 0xff1c0000 || be.Uint64(h[0x88:]) != 0 {
		t.Fatal("incorrect journal slot, subject identifier, or adjacent bytes")
	}
}
