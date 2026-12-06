package ciscoflash

import (
	"bytes"
	"io"
	"testing"
)

func TestClassBWalk(t *testing.T) {
	content := []byte{0x12, 0x34, 0x56}
	first, err := Header("first.bin", uint32(len(content)), 0x97cb)
	if err != nil {
		t.Fatal(err)
	}
	if got := first[:17]; !bytes.Equal(got, []byte{0xba, 0xd0, 0x0b, 0x1e, 0, 0, 0, 3, 0x97, 0xcb, 0xff, 0xff, 0, 0, 0, 0, 'f'}) {
		t.Fatalf("header prefix %x", got)
	}
	first[11] = 0xfe
	second, err := Header("second.bin", 1, 0xabff)
	if err != nil {
		t.Fatal(err)
	}
	data := append(first[:], content...)
	data = append(data, 0xff) // pad the odd file to the next boundary
	data = append(data, second[:]...)
	data = append(data, 0x54, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	entries, err := Open(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !entries[0].Deleted || entries[1].Deleted || entries[1].Name != "second.bin" {
		t.Fatalf("entries: %+v", entries)
	}
	for i, entry := range entries {
		computed, err := Checksum(entry.Data)
		if err != nil || computed != entry.Checksum {
			t.Fatalf("entry %d checksum = %#04x, %v", i, computed, err)
		}
	}
	payload, err := io.ReadAll(entries[1].Data)
	if err != nil || !bytes.Equal(payload, []byte{0x54}) {
		t.Fatalf("second payload = %x, %v", payload, err)
	}
	if _, err := Open(bytes.NewReader(data[:HeaderSize+2])); err == nil {
		t.Fatal("truncated file accepted")
	}
}
