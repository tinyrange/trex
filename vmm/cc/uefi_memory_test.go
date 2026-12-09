package cc

import (
	"testing"

	"github.com/tinyrange/trex/emulator/uefi"
	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor/x86state"
)

func TestEFIBootstrapHighRAM(t *testing.T) {
	for _, size := range []uint64{2 << 30, 3 << 30, 8 << 30, 16 << 30} {
		p := &pc{ram: make([]byte, 1<<20)}
		end := efiPhysicalEnd(size)
		installEFIBootstrapTables(p.ram, end)
		m := efiMemory{p: p, system: &x86state.SystemRegisters{Cr3: 0x1000, Efer: 1 << 10}}
		for _, addr := range []uint64{0, 0x80000, 0xfee00000, end - 1} {
			got, err := m.physical(addr)
			if err != nil || got != addr {
				t.Fatalf("size=%x addr=%x got=%x err=%v", size, addr, got, err)
			}
		}
		available := end - efiArenaBase
		for _, r := range efiReservations(size) {
			if r.Address+r.Pages*4096 > end {
				t.Fatal("reservation beyond physical RAM")
			}
			available -= r.Pages * 4096
		}
		if want := size - (4 << 20); available != want {
			t.Fatalf("available=%x want=%x", available, want)
		}
	}
}

func TestGOPPixelsLeaveTheFramebufferHeaderIntact(t *testing.T) {
	p := &pc{framebuffer: make([]byte, ramfb.Size), efi: &uefi.Firmware{}}
	p.framebuffer[0] = 0x54
	if efiFramebufferAddress%(4<<20) != 0 {
		t.Fatal("GOP pixels must support an aligned 4 MiB guest page")
	}
	m := efiMemory{p: p}
	if err := m.WriteMemory(efiFramebufferAddress, []byte{0x7f}); err != nil {
		t.Fatal(err)
	}
	if p.framebuffer[0] != 0x54 || p.framebuffer[ramfb.Pixels] != 0x7f {
		t.Fatal("GOP write did not reach the pixels independently of the header")
	}
}

func TestUSBKeyboardBootFallback(t *testing.T) {
	p := &pc{keyboard: newKeyboard(func(uint32, bool) error { return nil }), uhci: newUHCI(nil, func(uint32, bool) error { return nil })}
	if err := p.keyEvent("a", true); err != nil {
		t.Fatal(err)
	}
	if len(p.keyboard.queue) == 0 {
		t.Fatal("key lost before USB enumeration")
	}
	configureUSBTestDevice(t, p.uhci.devices[0], 0)
	n := len(p.keyboard.queue)
	if err := p.keyEvent("b", true); err != nil {
		t.Fatal(err)
	}
	if len(p.keyboard.queue) != n || p.uhci.devices[0].PendingReports() == 0 {
		t.Fatal("configured USB keyboard not used")
	}
}
