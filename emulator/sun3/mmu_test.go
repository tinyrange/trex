package sun3

import (
	"errors"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/m68k"
)

func TestVMEControllerProbe(t *testing.T) {
	disk, err := block.NewZeroDevice(4096, 512)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBus(cpu.NewAddressSpace(pageSize), disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	const pte = valid | writeEnable | systemOnly | 2<<26 | 0xff200000/pageSize
	b.mmu.page[0][0] = pte
	if err := b.WriteMemory(0, []byte{0x51}); err != nil {
		t.Fatal(err)
	}
	// Boot probes at +2 KiB to distinguish the 4 KiB SC card from SI.
	var data [2]byte
	if err := b.ReadMemory(0x800, data[:], cpu.Read); err != nil || data[0] != 0x51 {
		t.Fatalf("word probe: %x, %v", data, err)
	}
	for _, va := range []uint64{0x1000, 0x1ffe} {
		err := b.ReadMemory(va, data[:], cpu.Read)
		var fault *m68k.BusError
		if !errors.As(err, &fault) || fault.Address != uint32(va) || b.mmu.busError != 0x20 {
			t.Fatalf("outside VME aperture at %#x: %v", va, err)
		}
	}
	b.SetSupervisor(false)
	if err := b.ReadMemory(0, data[:], cpu.Read); err == nil || b.mmu.busError != 0x40 {
		t.Fatal("user access to supervisor VME mapping", err)
	}
}
