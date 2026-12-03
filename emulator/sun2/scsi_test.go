package sun2

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
	"github.com/tinyrange/trex/emulator/cpu"
)

func TestReadSixPhasesAndDMA(t *testing.T) {
	base, err := block.NewZeroDevice(8192, 512)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := blockstar.NewOverlayDevice(base, 8192, 4096)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte{0xa5}, 512)
	if _, err := disk.WriteAt(want, 512); err != nil {
		t.Fatal(err)
	}
	mem := cpu.NewAddressSpace(4096)
	if err := mem.Map(512, make([]byte, 512), cpu.Read|cpu.Write); err != nil {
		t.Fatal(err)
	}
	bus, err := NewBus(mem, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	bus.mmu.mapPage(dmaWindow, 0)
	write := func(offset uint64, p ...byte) {
		t.Helper()
		if err := bus.WriteMemory(adapterBase+offset, p); err != nil {
			t.Fatal(err)
		}
	}
	check := func(offset uint64, want ...byte) {
		t.Helper()
		p := make([]byte, len(want))
		if err := bus.ReadMemory(adapterBase+offset, p, cpu.Read); err != nil || !bytes.Equal(p, want) {
			t.Fatalf("register %d: got %x want %x: %v", offset, p, want, err)
		}
	}
	write(0, 2)
	write(4, 0, 32)
	check(4, 0, 32) // absent target
	write(4, 0, 0)
	write(0, 1)
	write(4, 0, 32)
	write(4, 0, 6)
	check(4, 0x0a, 0x46)
	write(8, 0, 0, 2, 0)
	write(12, 0xfd, 0xff)
	for _, b := range []byte{8, 0, 0, 1, 1, 0} {
		write(2, b)
	}
	check(4, 0x1b, 0x46)
	check(12, 0xff, 0xff)
	check(8, 0, 0, 4, 0)
	got := make([]byte, 512)
	if err := mem.ReadMemory(512, got, cpu.Read); err != nil || !bytes.Equal(got, want) {
		t.Fatal("DMA sector mismatch", err)
	}
	check(2, 0)
	check(4, 0x1f, 0x46)
	check(2, 0)
	check(4, 0, 6)
}
