package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestJournalStreamHeaders(t *testing.T) {
	headers := bytes.Repeat([]byte{0xd6}, 64)
	for _, written := range []int{0, 511, 512, 513, 1024, 4095, 4096} {
		got, err := JournalStreamHeaders(headers, written)
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range got {
			want := byte(0xd6)
			if i%8 == 7 && i/8 >= written/512 {
				want &^= 4
			}
			if b != want || headers[i] != 0xd6 {
				t.Fatalf("written=%d byte=%d: got %#x, want %#x (input %#x)", written, i, b, want, headers[i])
			}
		}
	}
	for _, written := range []int{-1, PageBytes + 1} {
		if _, err := JournalStreamHeaders(headers, written); err == nil {
			t.Errorf("accepted write position %d", written)
		}
	}
	if _, err := JournalStreamHeaders(headers[:63], 512); err == nil {
		t.Fatal("accepted truncated headers")
	}
}

func TestJournalRecoveryTable(t *testing.T) {
	// The optical installation's QDSNX and QAOSDIAJRN recovery entries.
	pairs := [][2]uint64{
		{0x31d1a97e09000000, 0x00ed73229f000000},
		{0x0249ade278000000, 0x116577870e000000},
	}
	page, err := JournalRecoveryTable(pairs)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if len(page) != PageBytes || be.Uint64(page) != 0x20700008039000a4 || be.Uint64(page[8:]) != 0x4a000000 ||
		be.Uint64(page[0x48:]) != 0 {
		t.Fatal("invalid cold journal registry header")
	}
	for i, pair := range pairs {
		row := page[0x100+i*32:]
		if be.Uint64(row) != pair[0] || be.Uint64(row[8:]) != 9<<56 ||
			be.Uint64(row[16:]) != pair[1] || be.Uint64(row[24:]) != 7<<56 {
			t.Fatalf("invalid recovery entries for pair %d", i)
		}
	}
	if len(bytes.Trim(page[0x140:], "\x00")) != 0 {
		t.Fatal("unexpected additional recovery entries")
	}
	for _, invalid := range [][][2]uint64{nil, {{0, 2 << 24}}, {{1 << 24, 1 << 24}}, {{0x4a000000, 3 << 24}}, {{1 << 24, 1}}} {
		if _, err := JournalRecoveryTable(invalid); err == nil {
			t.Errorf("accepted invalid registry %v", invalid)
		}
	}
}
