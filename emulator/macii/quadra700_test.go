package macii

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func TestQuadraROMWritesDoNotChangeFirmwareOrOverlay(t *testing.T) {
	rom := make([]byte, quadra700ROMSize)
	copy(rom[0x80:], []byte{0xab, 0xcd})
	const memorySize = 4 << 20
	memory := cpu.NewAddressSpace(memorySize)
	bus, err := NewQuadra700Bus(memory, memorySize, bytes.NewReader(rom), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []uint64{0x40800080, 0x80} {
		if err := bus.WriteMemory(address, []byte{0x12, 0x34}); err != nil {
			t.Fatal(err)
		}
	}
	var data [2]byte
	if err := bus.ReadMemory(0x80, data[:], cpu.Read); err != nil || data != [2]byte{0xab, 0xcd} {
		t.Fatalf("overlay bytes %x, error %v", data, err)
	}
	if err := bus.ReadMemory(0x40800080, data[:], cpu.Read); err != nil || data != [2]byte{0xab, 0xcd} {
		t.Fatalf("ROM bytes %x, error %v", data, err)
	}
	if err := bus.ReadMemory(0x80, data[:], cpu.Read); err != nil || data != [2]byte{} {
		t.Fatalf("underlying RAM bytes %x, error %v", data, err)
	}
}

func TestQuadraOrwellMovesSIMMWindowAfterSizing(t *testing.T) {
	const total = 20 << 20
	bus, err := NewQuadra700Bus(cpu.NewAddressSpace(total), total, bytes.NewReader(make([]byte, quadra700ROMSize)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var data [4]byte
	if err := bus.ReadMemory(0x40800000, data[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	programBankEnd := func(bank int, count byte) {
		t.Helper()
		for bit := range 6 {
			value := [4]byte{0, 0, 0, count >> bit}
			if err := bus.WriteMemory(0x5000e000+uint64((bank*6+bit)*4), value[:]); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(address uint64, want [4]byte) {
		t.Helper()
		if err := bus.ReadMemory(address, data[:], cpu.Read); err != nil || data != want {
			t.Fatalf("read at %#x = %x with %v, want %x", address, data, err, want)
		}
	}
	programBankEnd(0, 16)
	programBankEnd(1, 32)
	programBankEnd(2, 48)
	if err := bus.WriteMemory(0x5000e0a0, []byte{0, 0, 0xff, 0xff}); err != nil {
		t.Fatal(err)
	}
	absent := [4]byte{0xff, 0xff, 0xff, 0xff}
	marker := [4]byte{0x64, 0x5a, 0x82, 0x12}
	check(4<<20, absent)
	if err := bus.WriteMemory(64<<20, marker[:]); err != nil {
		t.Fatal(err)
	}
	check(64<<20, marker)
	check(80<<20, absent)

	programBankEnd(0, 1)
	programBankEnd(1, 5)
	if err := bus.WriteMemory(0x5000e0a0, []byte{0xff}); err != nil {
		t.Fatal(err)
	}
	check(4<<20, marker)
	check(64<<20, absent)
	check(20<<20, absent)
}
