package cc

import (
	"testing"

	"j5.nz/cc/hypervisor"
)

type memoryProbeCPU struct {
	hypervisor.X86
	value uint64
	size  uint32
	reads int
}

func (c *memoryProbeCPU) CompleteMMIORead(value uint64, size uint32) {
	c.value, c.size = value, size
	c.reads++
}

func TestUnassignedLowMemoryProbeHasNoBacking(t *testing.T) {
	c := &memoryProbeCPU{}
	p := &pc{cpu: c, ram: make([]byte, 16<<20), vga: newVGA(make([]byte, 32768))}
	ex := hypervisor.X86Exit{Address: 16 << 20, Size: 4, Write: true}
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
	ex.Write = false
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
	if c.reads != 1 || c.value != 0 || c.size != 4 {
		t.Fatal("absent RAM acquired backing", c)
	}
	// The last complete access in the gap is valid, but crossing into PCI
	// space, probing a real RAM address or wrapping the bus stays an error.
	ex.Address = uint64(pciMemoryBase) - 4
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
	for _, address := range []uint64{(16 << 20) - 4, uint64(pciMemoryBase) - 3, uint64(pciMemoryBase), ^uint64(0) - 1} {
		ex.Address = address
		if err := p.handleMMIO(ex); err == nil {
			t.Fatalf("unassigned bus hid unsupported access at %x", address)
		}
	}
	// Real VGA memory still routes to the planar device, not the bus gap.
	ex = hypervisor.X86Exit{Address: 0xa0000, Size: 1}
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
}

func TestFirmwareDecodeRangeReadsZero(t *testing.T) {
	c := &memoryProbeCPU{}
	p := &pc{cpu: c, ram: make([]byte, 16<<20), vga: newVGA(make([]byte, 32768))}
	// ReactOS's loader reads the processor block's thread word with paging
	// off. Like the QEMU control, the empty range reads zero.
	for _, ex := range []hypervisor.X86Exit{{Address: 0xffdff124, Size: 4}, {Address: 0xff000000, Size: 1}, {Address: 0xfffdfff8, Size: 8}} {
		c.value = 1
		if err := p.handleMMIO(ex); err != nil {
			t.Fatal(err)
		}
		if c.value != 0 || c.size != uint32(ex.Size) {
			t.Fatalf("read at %#x = %#x, want 0", ex.Address, c.value)
		}
		ex.Write = true
		if err := p.handleMMIO(ex); err != nil {
			t.Fatal(err)
		}
	}
	// Device apertures below the range and accesses straddling it stay strict.
	for _, address := range []uint64{0xfeffffff, 0xfefffffc, 0xfffdfffe} {
		if err := p.handleMMIO(hypervisor.X86Exit{Address: address, Size: 4}); err == nil {
			t.Fatalf("access at %#x reached the firmware decode range", address)
		}
	}
}

func TestHighFirmwareWindowReadsBIOS(t *testing.T) {
	c := &memoryProbeCPU{}
	p := &pc{cpu: c, ram: make([]byte, 1<<20)}
	copy(p.ram[0xffffc:], []byte{0x55, 0xaa, 0x12, 0x34})
	ex := hypervisor.X86Exit{Address: 0xfffffffc, Size: 4}
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
	if c.value != 0x3412aa55 {
		t.Fatalf("firmware window read %#x", c.value)
	}
	ex.Write = true
	if err := p.handleMMIO(ex); err != nil {
		t.Fatal(err)
	}
	if p.ram[0xffffc] != 0x55 {
		t.Fatal("write changed ROM alias")
	}
}
