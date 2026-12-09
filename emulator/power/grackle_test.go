package power

import (
	"encoding/binary"
	"math/bits"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/ata"
)

func TestPaddingtonATACommandLatchesNewReadyInterrupt(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	p := newPaddington()
	media, err := block.NewZeroDevice(4<<20, 512)
	if err != nil {
		t.Fatal(err)
	}
	drive, err := ata.NewDisk(media)
	if err != nil {
		t.Fatal(err)
	}
	p.disk = &drive
	c := m.CPUs[0]
	write := func(offset uint64, width int, value uint64) {
		t.Helper()
		if _, ok := p.access(c, offset, width, true, value); !ok {
			t.Fatalf("Paddington store at %#x failed", offset)
		}
	}
	const diskIRQ = 1 << 13
	write(0x24, 4, uint64(bits.ReverseBytes32(diskIRQ)))
	write(0x20020, 1, 1)
	write(0x20060, 1, 0x40)
	write(0x20070, 1, 0x20)
	write(0x28, 4, uint64(bits.ReverseBytes32(diskIRQ)))
	if c.external || p.irq[1].levels&diskIRQ == 0 {
		t.Fatal("clearing the edge latch should leave the asserted ATA pin alone")
	}
	for i := 0; i < 256; i++ {
		if _, ok := p.access(c, 0x20000, 2, false, 0); !ok {
			t.Fatal("ATA data read failed")
		}
	}
	write(0x20020, 1, 1)
	write(0x20070, 1, 0x20)
	if !c.external || p.irq[1].events&diskIRQ == 0 {
		t.Fatal("a fresh ATA data-ready transition was lost")
	}
}

func TestGrackleUnmappedBusAccessSignalsMachineCheck(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const pc = 0x1000
	c.PC, c.MSR, c.GPR[4] = pc, MSRME|MSREE, 0xff000004
	binary.BigEndian.PutUint32(m.Mem[pc:], 0x80640000) // lwz r3,0(r4)
	stop, err := m.Run(1)
	if err != nil || stop.Kind != "interrupt" || c.PC != VecMachineCheck || c.SRR0 != pc || c.SRR1 != machineCheckTEA|MSRME|MSREE || c.MSR&MSRME != 0 {
		t.Fatalf("machine check: %v, err=%v, pc=%#x, SRR0=%#x, SRR1=%#x, MSR=%#x", stop, err, c.PC, c.SRR0, c.SRR1, c.MSR)
	}
}

func TestIMacTimeBaseAndDecrementer(t *testing.T) {
	m := NewMachine(Config{Memory: 64 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	m.grackle.paddington = newPaddington()
	c := m.CPUs[0]
	m.tbOffset = 768
	tbl, _ := c.mfspr(268)
	if tbl != 25 {
		t.Fatalf("time base = %d, want 25", tbl)
	}
	c.SetDEC(2)
	if c.DEC() != 2 || c.decAt != 861 {
		t.Fatalf("DEC = %d, machine deadline = %d", c.DEC(), c.decAt)
	}
	m.tbOffset = 860
	if c.DEC() != 0 {
		t.Fatalf("DEC immediately before underflow = %#x", c.DEC())
	}
	m.tbOffset++
	if c.DEC() != 0xffffffff {
		t.Fatalf("DEC at underflow = %#x", c.DEC())
	}
	c.Interrupt(VecDecrementer, 0, 0)
	if c.decAt != m.legacyClockDeadline(28+(1<<32)) {
		t.Fatalf("next underflow deadline = %d", c.decAt)
	}
	m.tbOffset = uint64(m.legacyClockDeadline((1 << 32) + 19))
	tbl, _ = c.mfspr(268)
	tbu, _ := c.mfspr(269)
	if tbl != 19 || tbu != 1 {
		t.Fatalf("time base upper and lower = %#x:%#x, want 1:13", tbu, tbl)
	}
	dec := c.DEC()
	deadline := c.decAt
	c.mtspr(284, 0)
	c.mtspr(285, 0)
	tbl, _ = c.mfspr(268)
	tbu, _ = c.mfspr(269)
	if tbl != 0 || tbu != 0 || c.DEC() != dec || c.decAt != deadline {
		t.Fatalf("reset time base = %#x:%#x, DEC = %#x, deadline = %d", tbu, tbl, c.DEC(), c.decAt)
	}
	m.tbOffset += 768
	tbl, _ = c.mfspr(268)
	if tbl != 25 {
		t.Fatalf("time base since reset = %d, want 25", tbl)
	}
}

func TestGrackleMapBConfigurationAndRestore(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	write := func(address uint64, size int, value uint64) {
		t.Helper()
		if !c.Store(address, size, value) {
			t.Fatalf("config write at %#x failed", address)
		}
	}
	read := func(address uint64, size int, want uint64) {
		t.Helper()
		if value, ok := c.Load(address, size); !ok || value != want {
			t.Fatalf("config read at %#x = %#x, %v; want %#x", address, value, ok, want)
		}
	}
	write(grackleConfigAddr, 4, 0x00000080)
	read(grackleConfigData, 4, 0x57100200)
	write(grackleConfigData, 4, 0)
	read(grackleConfigData, 2, 0x5710)
	write(grackleConfigAddr, 4, 0x00080080)
	read(grackleConfigData, 4, 0xffffffff)
	write(grackleConfigAddr, 4, 0x70000080)
	write(grackleConfigData+3, 1, 0x5a)
	read(grackleConfigData+2, 2, 0x005a)
	cp := m.Checkpoint()
	write(grackleConfigData+3, 1, 0x37)
	write(grackleConfigAddr, 4, 0x00000080)
	if err := m.Restore(cp); err != nil {
		t.Fatal(err)
	}
	read(grackleConfigAddr, 4, 0x70000080)
	read(grackleConfigData+3, 1, 0x5a)
	m.Watch(grackleConfigAddr, grackleConfigAddr+4)
	write(grackleConfigAddr, 4, 0x00000080)
	if c.stop == nil || c.stop.Kind != "watch" {
		t.Fatal("Grackle configuration write did not trigger the physical watch")
	}
	c.stop = nil
	m.WatchReads(grackleConfigData, grackleConfigData+4)
	read(grackleConfigData, 4, 0x57100200)
	if c.stop == nil || c.stop.Kind != "watch" {
		t.Fatal("Grackle configuration read did not trigger the physical watch")
	}
}

func TestPaddingtonATATimingRegistersAreIndependent(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	m.grackle.paddington = newPaddington()
	c := m.CPUs[0]
	c.Store(grackleConfigAddr, 4, 0x3c800080)
	if pin, ok := c.Load(grackleConfigData+1, 1); !ok || pin != 0 {
		t.Fatalf("Paddington PCI interrupt pin = %d, %v; want none", pin, ok)
	}
	c.Store(grackleConfigAddr, 4, 0x10800080)
	c.Store(grackleConfigData, 4, 0x00008080)
	c.Store(grackleConfigAddr, 4, 0x04800080)
	c.Store(grackleConfigData, 1, 2)
	if !c.Store(0x80821200, 4, 0x26050000) {
		t.Fatal("the secondary ATA timing register rejected the firmware write")
	}
	primary, okPrimary := c.Load(0x80820200, 4)
	secondary, okSecondary := c.Load(0x80821200, 4)
	if !okPrimary || !okSecondary || primary != 0 || secondary != 0x26050000 {
		t.Fatalf("ATA timing primary %#x (%v), secondary %#x (%v)", primary, okPrimary, secondary, okSecondary)
	}
}

func TestPaddingtonSCCConsoleCheckpoint(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	p := newPaddington()
	m.grackle.paddington = p
	p.scc.InitializeConsole()
	console, err := p.serialConsole()
	if err != nil {
		t.Fatal(err)
	}
	const sccAData = 0x13030
	c := m.CPUs[0]
	if status, ok := p.access(c, 0x12002, 2, false, 0); !ok || status != 0x2c2c {
		t.Fatalf("compatibility control read %#x, %v; want duplicate status", status, ok)
	}
	if _, ok := p.access(c, sccAData, 1, true, 'a'); !ok {
		t.Fatal("SCC channel A would not transmit")
	}
	if _, err := console.WriteAvailable([]byte{'b'}); err != nil {
		t.Fatal(err)
	}
	cp := m.Checkpoint()
	read := func() {
		t.Helper()
		p := m.grackle.paddington
		if err := p.poll(c); err != nil {
			t.Fatal(err)
		}
		if data, ok := p.access(c, 0x12007, 1, false, 0); !ok || data != 'b' {
			t.Fatalf("SCC received %#x, %v", data, ok)
		}
		var buf [1]byte
		if n, err := console.ReadAvailable(buf[:]); err != nil || n != 1 || buf[0] != 'a' {
			t.Fatalf("console read %q, %d, %v", buf, n, err)
		}
	}
	read()
	if err := m.Restore(cp); err != nil {
		t.Fatal(err)
	}
	read()
}

func TestPaddingtonInterruptQuiesce(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	p := newPaddington()
	c := m.CPUs[0]
	p.setIRQ(c, 18, true)
	if value, ok := p.access(c, 0x20, 4, false, 0); !ok || value != 0 {
		t.Fatalf("masked event read %#x, %v", value, ok)
	}
	if _, ok := p.access(c, 0x24, 4, true, 0x00000480); !ok {
		t.Fatal("interrupt mask write failed")
	}
	if _, ok := p.access(c, 0, 4, true, 0xffffffff); !ok {
		t.Fatal("firmware quiesce write to the reserved word did not complete")
	}
	if value, ok := p.access(c, 0x20, 4, false, 0); !ok || value != 0x00000400 {
		t.Fatalf("unmasked event read %#x, %v", value, ok)
	}
	if _, ok := p.access(c, 0x28, 4, true, 0x00000080); !ok {
		t.Fatal("interrupt acknowledgment failed")
	}
	if value, ok := p.access(c, 0x20, 4, false, 0); !ok || value != 0 {
		t.Fatalf("event read after clear-all %#x, %v", value, ok)
	}
}

func TestPaddingtonEmulationModeAcknowledgesAnAssertedUSBInterrupt(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	p := newPaddington()
	c := m.CPUs[0]
	const usb = 1 << imacUSBIRQ
	write := func(register uint64, value uint32) {
		t.Helper()
		if _, ok := p.access(c, register, 4, true, uint64(bits.ReverseBytes32(value))); !ok {
			t.Fatalf("interrupt register %#x rejected write", register)
		}
	}
	write(0x24, paddingtonIRQEmulation|usb)
	p.setIRQ(c, imacUSBIRQ, true)
	if !c.external {
		t.Fatal("USB assertion did not raise a latched interrupt")
	}
	write(0x28, paddingtonIRQEmulation)
	p.setIRQ(c, imacUSBIRQ, true) // Polling sees the same asserted pin.
	if c.external || p.irq[1].levels&usb == 0 {
		t.Fatal("CPU interrupt remained active after acknowledgement or live status was lost")
	}
	p.setIRQ(c, imacUSBIRQ, false)
	if !c.external {
		t.Fatal("USB deassertion did not raise a new emulation-mode event")
	}
	write(0x28, paddingtonIRQEmulation)
	write(0x24, usb)
	p.setIRQ(c, imacUSBIRQ, true)
	write(0x28, usb)
	if !c.external {
		t.Fatal("native mode must keep delivering a live USB level")
	}
}

func TestGrackleBankRemapPreservesInstalledBytes(t *testing.T) {
	m := NewMachine(Config{Memory: 2 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	writeRegister := func(register uint32, value uint64, size int) {
		t.Helper()
		selector := uint64(0x80 | (register&^3)<<24)
		if !c.Store(grackleConfigAddr, 4, selector) ||
			!c.Store(grackleConfigData+uint64(register&3), size, value) {
			t.Fatalf("write of Grackle register %#x failed", register)
		}
	}
	writeRegister(0x90, 0x01000000, 4) // Bank zero maps 0–2 MiB.
	writeRegister(0x81, 2, 1)
	writeRegister(0x91, 3, 1) // Bank one maps 2–4 MiB.
	writeRegister(0xa0, 3, 1)
	if !c.Store(0x1234, 4, 0xabcdef09) {
		t.Fatal("write to primary bank failed")
	}
	if got, ok := c.Load(0x201234, 4); !ok || got != 0xabcdef09 {
		t.Fatalf("provisional alias = %#x, %v", got, ok)
	}
	// The firmware places its hashed page table in the provisional
	// high bank. Hardware must read the same backing as CPU stores.
	c.SPR[25] = 0x200000
	c.segmentRegisters[1] = 0x12
	group := uint64(0x200000 | ((0x12 ^ 1) << 6))
	if !c.Store(group, 4, 0x80000900) || !c.Store(group+4, 4, 0x1002) {
		t.Fatal("could not write the page table through the alias")
	}
	c.MSR |= MSRDR
	if got, ok := c.Load(0x10001234, 4); !ok || got != 0xabcdef09 {
		t.Fatalf("aliased page table load = %#x, %v", got, ok)
	}
	c.MSR &^= MSRDR
	writeRegister(0xa0, 1, 1)
	if got, ok := c.Load(0x1234, 4); !ok || got != 0xabcdef09 {
		t.Fatalf("remapped primary bank = %#x, %v", got, ok)
	}
	if _, ok := c.Load(0x201234, 4); ok {
		t.Fatal("disabled bank still responds")
	}
}
