package ata

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/block"
)

type writableATAMedia struct{ data []byte }

func (m *writableATAMedia) Geometry() block.Geometry {
	return block.Geometry{Size: int64(len(m.data)), LogicalBlockSize: diskSector}
}

func (m *writableATAMedia) Capabilities() block.Capabilities {
	return block.Capabilities{Writable: true}
}

func (m *writableATAMedia) ReadAt(p []byte, offset int64) (int, error) {
	return copy(p, m.data[offset:]), nil
}

func (m *writableATAMedia) WriteAt(p []byte, offset int64) (int, error) {
	return copy(m.data[offset:], p), nil
}

func TestDiskPIORoundTripAcrossSectors(t *testing.T) {
	media := &writableATAMedia{data: make([]byte, 4*diskSector)}
	disk, err := NewDisk(media)
	if err != nil {
		t.Fatal(err)
	}
	access := func(reg int, data []byte, write bool) {
		t.Helper()
		if err := disk.Access(reg, data, write); err != nil {
			t.Fatal(err)
		}
	}
	set := func(reg int, val byte) { access(reg, []byte{val}, true) }
	get := func(reg int) byte {
		var buf [1]byte
		access(reg, buf[:], false)
		return buf[0]
	}
	address := func(lba, count byte) {
		set(6, 0xe0)
		set(2, count)
		set(3, lba)
		set(4, 0)
		set(5, 0)
	}
	set(7, 0xec)
	if !disk.Interrupt() || get(8)&statusDRQ == 0 || !disk.Interrupt() || get(7)&statusDRQ == 0 || disk.Interrupt() {
		t.Fatal("IDENTIFY interrupt or status acknowledgement failed")
	}
	identity := make([]byte, diskSector)
	for i := 0; i < diskSector; i += 2 {
		access(0, identity[i:i+2], false)
	}
	if binary.LittleEndian.Uint32(identity[120:]) != 4 || get(8) != diskIdle {
		t.Fatal("IDENTIFY geometry or completion failed")
	}

	content := append(bytes.Repeat([]byte{0x52}, diskSector), bytes.Repeat([]byte{0xf1}, diskSector)...)
	address(1, 2)
	set(7, 0x30)
	if disk.Interrupt() || get(8)&statusDRQ == 0 {
		t.Fatal("first write phase is missing")
	}
	for i := 0; i < len(content); i += 4 {
		access(0, content[i:i+4], true)
		if i == diskSector-4 && (!disk.Interrupt() || get(2) != 1 || get(7)&statusDRQ == 0) {
			t.Fatal("second write phase is missing")
		}
	}
	if !disk.Interrupt() || get(7) != diskIdle || !bytes.Equal(media.data[diskSector:3*diskSector], content) {
		t.Fatal("ATA write did not persist to the block medium")
	}

	address(1, 2)
	set(7, 0x20)
	actual := make([]byte, len(content))
	for base := 0; base < len(actual); base += diskSector {
		if !disk.Interrupt() || get(7)&statusDRQ == 0 {
			t.Fatal("read phase is missing")
		}
		for i := base; i < base+diskSector; i += 4 {
			access(0, actual[i:i+4], false)
		}
	}
	if !bytes.Equal(actual, content) || get(7) != diskIdle || disk.Interrupt() {
		t.Fatal("ATA read finished with the wrong bytes or status")
	}
	address(3, 2)
	set(7, 0x20)
	if !disk.Interrupt() || get(7)&statusError == 0 || get(1) != 0x10 {
		t.Fatal("out-of-range READ did not report IDNF")
	}
}
