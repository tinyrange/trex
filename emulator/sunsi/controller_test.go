package sunsi

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
)

func TestInitiatorReadsInquiryOverDMA(t *testing.T) {
	media, err := block.NewZeroDevice(4096, 512)
	if err != nil {
		t.Fatal(err)
	}
	var dst [36]byte
	c, err := New(media, func(addr uint32, p []byte, a cpu.Access) error {
		if addr != 0x5800 || a != cpu.Write || len(p) != 36 {
			t.Fatalf("invalid DMA cycle: %#x %v len=%d", addr, a, len(p))
		}
		copy(dst[:], p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	write := func(addr uint64, values ...byte) {
		t.Helper()
		if err := c.Write(addr, values); err != nil {
			t.Fatal(err)
		}
	}
	read := func(addr uint64) byte {
		t.Helper()
		p := []byte{0}
		if err := c.Read(addr, p); err != nil {
			t.Fatal(err)
		}
		return p[0]
	}
	write(24, 0, 7)
	write(30, 0x3d, 0x40)
	write(0, 0x81)
	write(1, 5)
	write(1, 0)
	if got := read(4); got != 0x68 {
		t.Fatalf("command phase status %#x", got)
	}
	for _, b := range []byte{0x12, 0, 0, 0, 36, 0} {
		write(0, b)
		write(1, 0x11)
		write(1, 0)
	}
	if got := read(4); got != 0x64 {
		t.Fatalf("data-in phase %#x", got)
	}
	write(8, 0, 0, 0x58, 0)
	write(12, 0, 0, 0, 36)
	write(3, 1)
	write(2, 2)
	write(7, 0)
	write(24, 0, 0x17)
	if !bytes.Contains(dst[:], []byte("VME SCSI DISK")) || !c.Interrupt() || c.Vector() != 0x40 {
		t.Fatalf("incomplete INQUIRY: %q, irq=%v", dst, c.Interrupt())
	}
	if got := read(4); got != 0x6c {
		t.Fatalf("status phase %#x", got)
	}
	write(2, 0)
	read(7)
	if c.Interrupt() || read(0) != 0 {
		t.Fatal("unexpected status or IRQ")
	}
	write(1, 16)
	write(1, 0)
	if got := read(4); got != 0x7c {
		t.Fatalf("message-in phase %#x", got)
	}
	write(1, 16)
	write(1, 0)
	if read(4) != 0 {
		t.Fatal("target did not release the bus")
	}
}
