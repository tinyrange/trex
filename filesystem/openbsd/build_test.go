package openbsd

import (
	"bytes"
	"testing"
)

type memory []byte

func (m memory) ReadAt(p []byte, off int64) (int, error) { return copy(p, m[off:]), nil }
func (m memory) Size() int64                             { return int64(len(m)) }

func TestBuiltLabelReadsBack(t *testing.T) {
	const sectors = 1 << 16
	label, err := Build(sectors, 1024, sectors, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, []Slot{{Index: 0, Start: 1088, Sectors: 40000, Type: 7}, {Index: 1, Start: 41088, Sectors: 8000, Type: 1}})
	if err != nil {
		t.Fatal(err)
	}
	disk := make(memory, sectors*512)
	copy(disk[1025*512:], label)
	l, err := Open(disk, 1025*512)
	if err != nil {
		t.Fatal(err)
	}
	if l.Sectors != sectors || l.BoundStart != 1024 || l.BoundEnd != sectors || !bytes.Equal(l.UID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("label %+v", l)
	}
	a, swap, c := l.Partitions[0], l.Partitions[1], l.Partitions[2]
	if a.Start != 1088 || a.Sectors != 40000 || a.Type != 7 || swap.Type != 1 || c.Start != 0 || c.Sectors != sectors {
		t.Fatalf("partitions a=%+v b=%+v c=%+v", a, swap, c)
	}
	if _, err := Build(100, 50, 200, [8]byte{}, nil); err == nil {
		t.Fatal("bounds beyond the disk accepted")
	}
}
