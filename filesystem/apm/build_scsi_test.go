package apm

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestBuildClassicSCSI(t *testing.T) {
	driver := bytes.Repeat([]byte{0x39}, 513)
	volume := make([]byte, 2048)
	copy(volume[1024:], "BD")
	reader, err := BuildClassicSCSI(&starfile.Bytes{Data: volume}, &starfile.Bytes{Data: driver}, "System")
	if err != nil {
		t.Fatal(err)
	}
	file := starfile.NewReader("disk", reader)
	disk, err := Open(file, 512, 8)
	if err != nil {
		t.Fatal(err)
	}
	p := disk.Partitions
	if len(p) != 3 || disk.DeviceBlocks != 100 || string(p[1].Type) != "Apple_Driver" ||
		p[1].Start != 64 || p[1].BootSize != 513 || string(p[2].Type) != "Apple_HFS" || p[2].Start != 96 {
		t.Fatalf("unexpected layout: %+v", disk)
	}
	var ddr [8]byte
	if _, err := file.ReadAt(ddr[:], 18); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(ddr[:]) != p[1].Start || binary.BigEndian.Uint16(ddr[4:]) != 2 ||
		binary.BigEndian.Uint16(ddr[6:]) != 1 {
		t.Fatalf("invalid driver descriptor: %x", ddr)
	}
	for i, want := range map[int][]byte{1: driver, 2: volume} {
		got := make([]byte, len(want))
		if _, err := p[i].Data.ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("partition %d payload differs: %v", i, err)
		}
	}
}
