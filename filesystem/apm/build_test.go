package apm

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestBuildHFSOpticalWithDriversPreservesDriverLocations(t *testing.T) {
	const recordSize, sectorSize, records = 512, 2048, 4
	donor := make([]byte, 16*sectorSize)
	copy(donor, mapHeader(recordSize, records, 16))
	binary.BigEndian.PutUint16(donor[2:], sectorSize)
	binary.BigEndian.PutUint16(donor[16:], 1)
	binary.BigEndian.PutUint32(donor[18:], 4)
	binary.BigEndian.PutUint16(donor[22:], 4)
	writePartition(donor[recordSize:], records, 1, records, 0x13, "Apple", "Apple_partition_map")
	writePartition(donor[2*recordSize:], records, 8, 4, 0x13, "Patches", "Apple_Patches")
	writePartition(donor[3*recordSize:], records, 16, 4, 0x13, "ATAPI", "Apple_Driver_ATAPI")
	writePartition(donor[4*recordSize:], records, 24, 40, 0x13, "Donor", "Apple_HFS")
	patch, driver := bytes.Repeat([]byte{0x93}, sectorSize), bytes.Repeat([]byte{0xaa}, sectorSize)
	copy(donor[2*sectorSize:], patch)
	copy(donor[4*sectorSize:], driver)
	volume := bytes.Repeat([]byte{0xb6}, 5*recordSize)
	copy(volume[1024:], "BD")
	image, err := BuildHFSOpticalWithDrivers(&starfile.Bytes{Data: volume}, "Replacement", &starfile.Bytes{Data: donor})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Open(starfile.NewReader("optical disc", image), recordSize, records)
	if err != nil {
		t.Fatal(err)
	}
	hfs := m.Partitions[3]
	if image.Size() != 8*sectorSize || m.DeviceBlocks != 8 || hfs.Start != 24 || hfs.Blocks != 5 ||
		hfs.DataBlocks != 5 || string(hfs.Name) != "Replacement" || string(m.Partitions[1].Type) != "Apple_Free" ||
		len(m.Partitions[1].Name) != 0 {
		t.Fatalf("unexpected replacement map: %+v", m)
	}
	got := make([]byte, len(donor[:image.Size()]))
	if _, err := image.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[16:24], donor[16:24]) ||
		!bytes.Equal(got[4*sectorSize:5*sectorSize], driver) ||
		!bytes.Equal(got[2*sectorSize:3*sectorSize], make([]byte, sectorSize)) ||
		!bytes.Equal(got[6*sectorSize:6*sectorSize+len(volume)], volume) {
		t.Fatal("optical driver, skipped patches or replacement HFS payload differ")
	}
}

func TestBuildHFSOpticalPreservesVolume(t *testing.T) {
	volume := bytes.Repeat([]byte{0x36}, 2560)
	copy(volume[1024:], "BD")
	reader, err := BuildHFSOptical(&starfile.Bytes{Data: volume}, "System")
	if err != nil {
		t.Fatal(err)
	}
	file := starfile.NewReader("disc", reader)
	disc, err := Open(file, 512, 8)
	if err != nil {
		t.Fatal(err)
	}
	if disc.DeviceBlockSize != 2048 || disc.DeviceBlocks != 3 || file.Size() != 6144 || len(disc.Partitions) != 2 {
		t.Fatalf("unexpected device geometry: %+v", disc)
	}
	part := disc.Partitions[1]
	if string(part.Type) != "Apple_HFS" || part.Start != 4 || part.Blocks != 5 || part.Status != 0x13 {
		t.Fatalf("unexpected optical partition: %+v", part)
	}
	got := make([]byte, len(volume))
	if _, err := part.Data.ReadAt(got, 0); err != nil || !bytes.Equal(got, volume) {
		t.Fatalf("HFS bytes differ: %v", err)
	}
	pad := make([]byte, 4096-len(volume))
	if _, err := file.ReadAt(pad, int64(2048+len(volume))); err != nil || !bytes.Equal(pad, make([]byte, len(pad))) {
		t.Fatalf("optical sector padding differs: %v", err)
	}
}

func TestBuildHFSDiskUsesWritable512ByteMap(t *testing.T) {
	volume := bytes.Repeat([]byte{0x36}, 4096)
	copy(volume[1024:], "H+")
	image, err := BuildHFSDisk(bytes.NewReader(volume), "Mac OS X")
	if err != nil {
		t.Fatal(err)
	}
	file := starfile.NewReader("disk", image)
	disk, err := Open(file, 512, 8)
	if err != nil {
		t.Fatal(err)
	}
	if disk.DeviceBlockSize != 512 || disk.DeviceBlocks != 72 || len(disk.Partitions) != 2 {
		t.Fatalf("unexpected disk geometry: %+v", disk)
	}
	part := disk.Partitions[1]
	if part.Start != 64 || part.Blocks != 8 || part.Status != 0x33 || string(part.Type) != "Apple_HFS" {
		t.Fatalf("unexpected HFS disk partition: %+v", part)
	}
	volume[1026] = 0xff
	var signature [3]byte
	if _, err := part.Data.ReadAt(signature[:], 1024); err != nil || signature != [3]byte{'H', '+', 0xff} {
		t.Fatalf("borrowed HFS header = %x, err = %v", signature, err)
	}
}
