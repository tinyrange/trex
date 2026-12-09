package ata

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/block"
)

type observedDisc struct {
	block.Device
	reads, largest int
}

func (d *observedDisc) ReadAt(data []byte, offset int64) (int, error) {
	d.reads++
	d.largest = max(d.largest, len(data))
	return d.Device.ReadAt(data, offset)
}

func TestPacketLargeReadStreamsOnePhaseAtATime(t *testing.T) {
	const sector, lba, sectors, phase = 2048, 7, 910, 31 * 2048
	content := make([]byte, (lba+sectors)*sector)
	for i := range content {
		content[i] = byte(i ^ (i >> 11))
	}
	media, err := block.NewFileDevice(bytes.NewReader(content), block.FileDeviceOptions{LogicalBlockSize: sector})
	if err != nil {
		t.Fatal(err)
	}
	disc := &observedDisc{Device: media}
	drive, err := NewPacket(disc)
	if err != nil {
		t.Fatal(err)
	}
	access := func(register int, data []byte, write bool) {
		t.Helper()
		if err := drive.Access(register, data, write); err != nil {
			t.Fatal(err)
		}
	}
	get := func(register int) byte {
		var data [1]byte
		access(register, data[:], false)
		return data[0]
	}
	access(4, []byte{phase & 0xff}, true)
	access(5, []byte{phase >> 8}, true)
	access(7, []byte{0xa0}, true)
	command := [12]byte{0xa8}
	binary.BigEndian.PutUint32(command[2:], lba)
	binary.BigEndian.PutUint32(command[6:], sectors)
	for i := 0; i < len(command); i += 2 {
		access(0, command[i:i+2], true)
	}
	output := make([]byte, sectors*sector)
	for offset := 0; offset < len(output); offset += phase {
		count := min(phase, len(output)-offset)
		if disc.reads != offset/phase+1 || disc.largest != phase || !drive.Interrupt() ||
			int(get(4))|int(get(5))<<8 != count || get(7)&statusDRQ == 0 {
			t.Fatalf("incorrect phase at %#x: reads=%d, maximum read=%d", offset, disc.reads, disc.largest)
		}
		for i := offset; i < offset+count; i += 4 {
			access(0, output[i:i+4], false)
		}
	}
	if !bytes.Equal(output, content[lba*sector:]) || !drive.Interrupt() || get(2) != 3 || get(7) != statusReady {
		t.Fatal("large packet did not return the expected media bytes and status")
	}
}

func TestPacketReadTransferPhases(t *testing.T) {
	content := bytes.Repeat([]byte{0x56, 0x78, 0x9a, 0xbc}, 512)
	media, err := block.NewFileDevice(bytes.NewReader(content), block.FileDeviceOptions{LogicalBlockSize: 2048})
	if err != nil {
		t.Fatal(err)
	}
	drive, err := NewPacket(media)
	if err != nil {
		t.Fatal(err)
	}
	write := func(reg int, payload []byte) {
		t.Helper()
		if err := drive.Access(reg, payload, true); err != nil {
			t.Fatal(err)
		}
	}
	register := func(reg int) byte {
		t.Helper()
		var data [1]byte
		if err := drive.Access(reg, data[:], false); err != nil {
			t.Fatal(err)
		}
		return data[0]
	}
	if register(4) != 0x14 || register(5) != 0xeb {
		t.Fatal("packet reset signature is missing")
	}
	write(4, []byte{0})
	write(5, []byte{4})
	write(7, []byte{0xa0})
	if register(2) != 1 || register(8)&statusDRQ == 0 {
		t.Fatal("drive did not request the packet")
	}
	command := [12]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}
	for i := 0; i < len(command); i += 2 {
		write(0, command[i:i+2])
	}
	actual := make([]byte, len(content))
	for offset := 0; offset < len(actual); offset += 1024 {
		if !drive.Interrupt() || register(2) != 2 || register(4) != 0 || register(5) != 4 {
			t.Fatalf("no 1024-byte data phase at %d", offset)
		}
		register(7)
		for i := offset; i < offset+1024; i += 2 {
			if err := drive.Access(0, actual[i:i+2], false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !bytes.Equal(actual, content) || !drive.Interrupt() || register(2) != 3 || register(7) != statusReady {
		t.Fatal("packet completion did not deliver the disc sector")
	}
}
