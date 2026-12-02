package aixlvm

import (
	"bytes"
	"testing"
)

func TestClassicVGMetadata(t *testing.T) {
	g := Group{DiskSectors: 2097152, PartitionShift: 22, GroupID: 1, PhysicalID: 2, Seconds: 42, Volumes: []Volume{{Name: "hd5", MaxPartitions: 128, Partitions: []uint16{1}, Relocatable: true}, {Name: "hd2", MaxPartitions: 512, Partitions: []uint16{105, 116}, Relocatable: true}}}
	m, err := Metadata(g)
	if err != nil {
		t.Fatal(err)
	}
	block := func(n, len int) []byte { return m[(n-1)*512 : (n-1+len)*512] }
	if !bytes.Equal(block(7, 1), block(70, 1)) || !bytes.Equal(block(136, 562), block(706, 562)) || !bytes.Equal(block(128, 8), block(698, 8)) {
		t.Fatal("metadata copies disagree")
	}
	pv := block(153, 17)
	if !bytes.Equal(pv[116*32:116*32+10], []byte{0, 2, 0, 0, 0, 0, 0, 2, 0, 1}) {
		t.Fatal("discontiguous logical partition mapping")
	}
	g.Volumes[1].Partitions[0] = 1
	if _, err = Metadata(g); err == nil {
		t.Fatal("accepted overlapping partitions")
	}
}
