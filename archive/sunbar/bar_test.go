package sunbar

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/tinyrange/trex/storage"
)

func TestSplitPayloadAndLink(t *testing.T) {
	volume := func(n, skip int) []byte {
		b := make([]byte, block)
		b[65] = 'V'
		copy(b[67:], fmt.Sprint(n))
		copy(b[24:], fmt.Sprintf("%o", skip))
		copy(b[84:], "root")
		return b
	}
	file := func(name, target string, size int) []byte {
		b := make([]byte, block)
		copy(b, "755")
		copy(b[24:], fmt.Sprintf("%o", size))
		copy(b[84:], name)
		b[64] = '0'
		if target != "" {
			b[64] = '1'
			copy(b[85+len(name):], target)
		}
		check := 8 * int(' ')
		for _, c := range b {
			check += int(c)
		}
		copy(b[48:], fmt.Sprintf("%6o", check))
		return b
	}
	v1 := append(volume(1, 0), file("a", "", 513)...)
	v1 = append(v1, bytes.Repeat([]byte{'x'}, block)...)
	v2 := append(volume(2, block), make([]byte, block)...)
	v2[block] = 'y'
	v2 = append(v2, file("b", "a", 513)...)
	v2 = append(v2, make([]byte, 2*block)...)
	read := func() ([]Entry, error) { return Read([]storage.Reader{bytes.NewReader(v1), bytes.NewReader(v2)}, 513) }
	entries, err := read()
	if err != nil || len(entries) != 2 {
		t.Fatalf("split BAR: %v (%d entries)", err, len(entries))
	}
	data, err := io.ReadAll(io.NewSectionReader(entries[0].Data, 0, entries[0].Data.Size()))
	if err != nil || !bytes.Equal(data, append(bytes.Repeat([]byte{'x'}, block), 'y')) || entries[1].Target != "a" || !entries[1].Hardlink || entries[1].Data != nil {
		t.Fatalf("wrong reassembled payload or hard link: %v", err)
	}
	v2[24] = '0'
	v2[25] = 0
	if _, err = read(); err == nil {
		t.Fatal("accepted incorrect continuation offset")
	}
	copy(v2[24:], []byte{'1', '0', '0', '0', 0})
	v2[2*block+84] = 'c'
	if _, err = read(); err == nil {
		t.Fatal("accepted damaged file header")
	}
}
