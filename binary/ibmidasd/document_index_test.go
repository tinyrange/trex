package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFiledFolderIndexKeys(t *testing.T) {
	const sid = 0x35000000
	const cal = 0x07d5060c0f291650
	input := []FiledObject{{Path: "TOP/ENGLISH", Address: sid, Calendar: cal, Folder: true}, {Path: "TOP/ENGLISH/DOC", Address: sid + 1<<24, Calendar: cal + 1}}
	rows, err := documentIndexRows("SWFL", input)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	be := binary.BigEndian
	expect := cp037("TOP/ENGLISH")
	if !bytes.Equal(rows[0].key[8:8+len(expect)], expect) || !bytes.Equal(rows[1].key[:len(expect)], expect) ||
		be.Uint64(rows[0].data) != cal || be.Uint64(rows[1].data[112:]) != cal {
		t.Fatal("folder path/calendar lookup")
	}
	for _, r := range rows {
		if len(r.key) != 93 || len(r.data) != 136 || r.data[120] != 2 || be.Uint64(r.data[104:]) != sid+0x1900 {
			t.Fatal("lost tagged filing pointer")
		}
	}
	rows, err = documentIndexRows("SWILL", input)
	if err != nil || len(rows) != 2 || be.Uint64(rows[1].key) != cal+1 || be.Uint16(rows[1].data[8:]) != 1 {
		t.Fatal("document LADN lookup", err)
	}
	input[1].Calendar = cal
	if _, err := documentIndexRows("SWILL", input); err == nil {
		t.Fatal("accepted duplicate LADNs")
	}
}

func TestEmptyDocumentReservationIndex(t *testing.T) {
	const p, sp = 1 << 24, 2 << 24
	m, a, err := DocumentIndex("SWRL", p, sp, 3<<24, 4<<24, 1, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := make([]byte, PageBytes)
	if _, err := m.ReadAt(h, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if m.Size() != PageBytes || be.Uint64(h[24:]) != sp+512 || be.Uint64(h[0x480:]) != 0 || be.Uint64(h[0x4a8:]) != p+2*PageBytes {
		t.Fatal("empty document reservation index geometry")
	}
	if _, err := a.ReadAt(h, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(h[0x3f8:]) != p+0xe00 || be.Uint16(h[0x404:]) != 0x2800 {
		t.Fatal("auxiliary reservation header or back reference")
	}
}
