package sun4

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/sparc"
)

func TestVMEProbeAndBusErrorLatch(t *testing.T) {
	media, err := block.NewZeroDevice(4096, 512)
	if err != nil {
		t.Fatal(err)
	}
	bus, err := NewBus(cpu.NewAddressSpace(pageSize), media, nil, "sc")
	if err != nil {
		t.Fatal(err)
	}
	if err = bus.WriteASI(3, 0, []byte{0, 2}); err != nil {
		t.Fatal(err)
	}
	if err = bus.WriteASI(4, 0, []byte{0xe8, 0x07, 0xf9, 0x00}); err != nil {
		t.Fatal(err)
	}
	if err = bus.WriteMemory(0, []byte{0x51}); err != nil {
		t.Fatal(err)
	}
	var data [2]byte
	if err = bus.ReadMemory(0x800, data[:], cpu.Read); err != nil || data != [2]byte{0x51, 0xff} {
		t.Fatalf("SC probe: %x, %v", data, err)
	}
	for _, tc := range []struct {
		va     uint32
		user   bool
		status byte
	}{{0x1000, false, 0x20}, {0, true, 0x40}, {0x2000, false, 0x80}} {
		bus.SetSupervisor(!tc.user)
		var fault *sparc.AccessFault
		if err = bus.ReadMemory(uint64(tc.va), data[:], cpu.Read); !errors.As(err, &fault) || fault.Address != tc.va || fault.Status != tc.status {
			t.Fatalf("fault at %#x: %v", tc.va, err)
		}
		if va := binary.BigEndian.Uint32(bus.memerr[4:]); va != tc.va {
			t.Fatalf("fault address register contains %#x, want %#x", va, tc.va)
		}
		if err = bus.ReadASI(2, 0x60000000, data[:1]); err != nil || data[0] != tc.status {
			t.Fatalf("latched error: %x %v", data[0], err)
		}
		if err = bus.ReadASI(2, 0x60000000, data[:1]); err != nil || data[0] != 0 {
			t.Fatalf("latched error persisted: %x %v", data[0], err)
		}
	}
}
