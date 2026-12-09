package macii

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestResetAndVIAOverlay(t *testing.T) {
	rom := make([]byte, romSize)
	binary.BigEndian.PutUint32(rom, 0x2000)
	binary.BigEndian.PutUint32(rom[4:], 0x40800010)
	copy(rom[16:], []byte{0x4e, 0x70}) // RESET in the permanent ROM
	mem := cpu.NewAddressSpace(1 << 20)
	b, err := NewBus(mem, 1<<20, &starfile.Bytes{Data: rom}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.ResetCPU()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := p.Register("a7")
	if err != nil || sp != 0x2000 || p.PC() != 0x40800010 {
		t.Fatalf("reset vectors: sp=%x pc=%x err=%v", sp, p.PC(), err)
	}
	// Port A output selects RAM. Writing only the latch while PA4 is
	// configured as input leaves the overlay in place.
	if err := b.WriteMemory(0x50f01e00, []byte{0}); err != nil {
		t.Fatal(err)
	}
	var word [4]byte
	if err := b.ReadMemory(0, word[:], cpu.Read); err != nil || binary.BigEndian.Uint32(word[:]) != 0x2000 {
		t.Fatalf("reset overlay disabled by an input pin: %x %v", word, err)
	}
	if err := b.WriteMemory(0x50000600, []byte{0x10}); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteMemory(0, []byte{0x12}); err != nil {
		t.Fatal(err)
	}
	if err := b.ReadMemory(0, word[:], cpu.Read); err != nil || word[0] != 0x12 {
		t.Fatalf("RAM not mapped after driving PA4: %x %v", word, err)
	}
	if _, err := p.Step(b); err != nil || p.PC() != 0x40800012 {
		t.Fatalf("RESET instruction: pc=%x err=%v", p.PC(), err)
	}
	if err := b.ReadMemory(0, word[:], cpu.Read); err != nil || binary.BigEndian.Uint32(word[:]) != 0x2000 {
		t.Fatalf("RESET did not restore overlay: %x %v", word, err)
	}
}

func TestMacIISCSIPseudoDMAReadsSector(t *testing.T) {
	sector := make([]byte, 512)
	for i := range sector {
		sector[i] = byte(i)
	}
	disk, err := block.NewFileDevice(&starfile.Bytes{Data: sector}, block.FileDeviceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBus(cpu.NewAddressSpace(1<<20), 1<<20, &starfile.Bytes{Data: make([]byte, romSize)}, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	const scsi = 0x50f10000
	write := func(reg uint64, value byte) {
		t.Helper()
		if err := b.WriteMemory(scsi+reg*16, []byte{value}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(reg uint64) byte {
		t.Helper()
		var v [1]byte
		if err := b.ReadMemory(scsi+reg*16, v[:], cpu.Read); err != nil {
			t.Fatal(err)
		}
		return v[0]
	}
	write(0, 0x81) // target 0 and host 7
	write(1, 5)
	write(1, 0)
	for _, v := range []byte{8, 0, 0, 0, 1, 0} { // READ(6), LBA 0
		write(0, v)
		write(1, 0x11)
		write(1, 0)
	}
	write(3, 1)
	write(2, 2)
	write(7, 0)
	if read(5)&0x48 != 0x48 {
		t.Fatal("programmed data phase did not raise DRQ")
	}
	got := make([]byte, len(sector))
	for i := 0; i < len(got); i += 4 {
		if err := b.ReadMemory(0x50f12060, got[i:i+4], cpu.Read); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, sector) || read(5)&0x40 != 0 || read(0) != 0 {
		t.Fatal("pseudo-DMA did not deliver the full sector and return GOOD status")
	}
}

func TestMacIIRTCViaPinsAndReset(t *testing.T) {
	b, err := NewBus(cpu.NewAddressSpace(1<<20), 1<<20, &starfile.Bytes{Data: make([]byte, romSize)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const portB = 0x50f00000
	const directionB = portB + 0x400
	write := func(addr uint64, value byte) {
		t.Helper()
		if err := b.WriteMemory(addr, []byte{value}); err != nil {
			t.Fatal(err)
		}
	}
	send := func(data byte) {
		for i := 7; i >= 0; i-- {
			bit := data >> i & 1
			write(portB, 2|bit)
			write(portB, bit)
		}
	}
	write(portB, 7)
	write(directionB, 7)
	write(portB, 2)
	send(0x3b) // write extended PRAM bank 3
	send(0x59) // address $76
	send(0xa5)
	write(portB, 7)
	b.ResetPeripherals()

	write(portB, 7)
	write(directionB, 7)
	write(portB, 2)
	send(0xbb) // read extended PRAM bank 3
	send(0x59)
	write(directionB, 6)
	var got byte
	for range 8 {
		write(portB, 2)
		write(portB, 0)
		var data [1]byte
		if err := b.ReadMemory(portB, data[:], cpu.Read); err != nil {
			t.Fatal(err)
		}
		got = got<<1 | data[0]&1
	}
	if got != 0xa5 {
		t.Fatalf("RTC DATA pin returned %#x after peripheral reset", got)
	}
}
