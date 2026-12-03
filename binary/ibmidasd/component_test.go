package ibmidasd

import (
	"bytes"
	"testing"
)

func TestCompactComponentLeaf(t *testing.T) {
	const segment = uint64(0x8020800001000000)
	slot, err := EncodeComponentEntry(ComponentEntry{Key: 0x243, Extents: []ComponentExtent{{1, 0x1234, 11, 0x40}}})
	if err != nil {
		t.Fatal(err)
	}
	page, err := NewComponentLeaf(segment, segment+0x13000, 0x800000, 3, [][]byte{slot})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadComponentLeaf(bytes.NewReader(page))
	if err != nil || got.Slots != 1 || got.HeaderFlags != 0x800000 || got.HeaderCount != 3 || got.Previous != segment+0x13000 {
		t.Fatalf("compact leaf %+v, %v", got, err)
	}
	if !bytes.Equal(page[0x60:0x88], slot) || !bytes.Equal(page[24:96], make([]byte, 72)) || !bytes.Equal(page[136:], make([]byte, PageBytes-136)) {
		t.Fatal("unexpected slot, activity fields or unused data")
	}
	inactive := bytes.Clone(slot)
	inactive[6] |= 8
	for _, slots := range [][][]byte{{inactive}, {slot, slot}, {slot[:39]}, {make([]byte, 40)}} {
		if _, err := NewComponentLeaf(segment, 0, 0, 1, slots); err == nil {
			t.Fatal("accepted invalid slots")
		}
	}
	if _, err := NewComponentLeaf(segment, segment+(1<<24), 0, 1, nil); err == nil {
		t.Fatal("accepted link to another segment")
	}
}
