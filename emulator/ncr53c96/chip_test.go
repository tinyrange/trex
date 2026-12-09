package ncr53c96

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
)

func TestSelectionAndDMAReadThroughStatus(t *testing.T) {
	sector := make([]byte, 512)
	for i := range sector {
		sector[i] = byte(i)
	}
	media, err := block.NewFileDevice(bytes.NewReader(sector), block.FileDeviceOptions{LogicalBlockSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(media, scsi.DiskIdentity{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	write := func(reg uint64, value byte) {
		t.Helper()
		if err := c.WriteRegister(reg, value); err != nil {
			t.Fatal(err)
		}
	}
	write(4, 2)
	write(3, 0x41)
	if result := c.ReadRegister(5); result != irqDisconnect || c.Interrupt() {
		t.Fatalf("empty target: interrupt %02x, line %v", result, c.Interrupt())
	}
	write(4, 3)
	for _, value := range []byte{0x80, 0x08, 0, 0, 0, 1, 0} {
		write(2, value)
	}
	write(3, 0x42)
	if status, result := c.ReadRegister(4), c.ReadRegister(5); status != 0x80|phaseIn || result != irqService|irqComplete {
		t.Fatalf("READ selection: status %02x, interrupt %02x", status, result)
	}
	// The initiator can split a single data phase into multiple transfers.
	for _, chunk := range [][]byte{sector[:192], sector[192:]} {
		write(0, byte(len(chunk)))
		write(1, byte(len(chunk)>>8))
		write(3, 0x90)
		for i, expected := range chunk {
			got, err := c.DMARead()
			if err != nil || got != expected {
				t.Fatalf("DMA byte %d: got %02x, want %02x, error %v", i, got, expected, err)
			}
		}
		if !c.terminal || c.DMARequest() || c.ReadRegister(5) != irqService {
			t.Fatal("DMA did not signal the programmed transfer boundary")
		}
	}
	if c.ReadRegister(4)&7 != phaseStatus {
		t.Fatal("successful READ did not advance to status")
	}
	write(3, 0x11)
	if c.ReadRegister(7) != 2 || c.ReadRegister(2) != 0 || c.ReadRegister(2) != 0 || c.ReadRegister(5) != irqComplete {
		t.Fatal("expected GOOD status and COMMAND COMPLETE message")
	}
	write(3, 0x12)
	if c.ReadRegister(5) != irqDisconnect {
		t.Fatal("controller did not disconnect after message acknowledgement")
	}
}

func TestDMASelectionAcceptsCommandTail(t *testing.T) {
	media, err := block.NewZeroDevice(512, 512)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(media, scsi.DiskIdentity{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	write := func(reg uint64, value byte) {
		t.Helper()
		if err := c.WriteRegister(reg, value); err != nil {
			t.Fatal(err)
		}
	}

	// Five bytes of TEST UNIT READY come from the FIFO, and the command
	// sequencer waits for the sixth on DACK before generating completion.
	write(0, 1)
	write(3, 0xc1)
	for range 5 {
		write(2, 0)
	}
	if !c.DMARequest() || c.Interrupt() || c.ReadRegister(7) != 0 {
		t.Fatal("DMA select did not drain the FIFO and wait for the last command byte")
	}
	if err := c.DMAWrite(0); err != nil {
		t.Fatal(err)
	}
	if status, interrupt := c.ReadRegister(4), c.ReadRegister(5); status != 0x90|phaseStatus || interrupt != irqService|irqComplete {
		t.Fatalf("DMA selection ended with status %02x and interrupt %02x", status, interrupt)
	}
}
