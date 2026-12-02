package vax

import (
	"bytes"
	"testing"
)

func bootSector() []byte {
	disc := make([]byte, 1024)
	disc[2], disc[3], disc[6] = 12, 1, 1
	copy(disc[24:], []byte{0x18, 0, 2, 0xe5})
	le.PutUint32(disc[32:], 1)
	le.PutUint32(disc[36:], 512)
	le.PutUint32(disc[40:], 4)
	le.PutUint32(disc[44:], 517)
	disc[516] = 1 // NOP
	return disc
}

func TestBootstrap(t *testing.T) {
	disc := bootSector()
	m, err := Boot(bytes.NewReader(disc), 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if m.R[sp] != 512 || m.R[1] != 8 || m.R[pc] != 516 {
		t.Fatal(m.R)
	}
	if err := m.Step(); err != nil || m.R[pc] != 517 || m.Instructions != 1 {
		t.Fatal(err, m.R[pc])
	}
	for _, at := range []int{2, 3, 4, 24, 27, 32, 40, 44} {
		bad := bytes.Clone(disc)
		bad[at] ^= 1
		if _, err := Boot(bytes.NewReader(bad), 2<<20); err == nil {
			t.Fatalf("accepted malformed bootstrap at byte %d", at)
		}
	}
}

func TestASTInterruptAndREI(t *testing.T) {
	m := &Machine{RAM: make([]byte, 4096), mode: 2, previous: 3, ast: 4, sisr: 4}
	m.R[pc], m.R[sp], m.stacks[0] = 0x234, 0x900, 0x800
	le.PutUint32(m.RAM[0x88:], 0x400)
	m.RAM[0x400] = 2 // REI
	before := m.status()
	if err := m.Step(); err != nil {
		t.Fatal(err)
	}
	if m.mode != 0 || m.previous != 0 || m.ipl != 2 || m.R[pc] != 0x400 || m.R[sp] != 0x7f8 ||
		m.read(0x7f8, 4) != 0x234 || m.read(0x7fc, 4) != before {
		t.Fatalf("bad AST interrupt frame: PC %#x, PSL %#x, SP %#x", m.R[pc], m.status(), m.R[sp])
	}
	if err := m.Step(); err != nil || m.status() != before || m.R[sp] != 0x900 || m.R[pc] != 0x234 {
		t.Fatal(err, m.R, m.status())
	}
	// A fault records the previous access mode, including when directed to the interrupt stack.
	le.PutUint32(m.RAM[0x20:], 0x401)
	m.stacks[4] = 0xf00
	m.vector(0x20, 0, false)
	if m.previous != 2 || !m.interruptStack || m.ipl != 31 {
		t.Fatal(m.status())
	}
}

func TestNoncontiguousPageWriteAndFault(t *testing.T) {
	m := &Machine{RAM: make([]byte, 4096), mapped: true}
	m.pageTables[5] = 2
	le.PutUint32(m.RAM, 0x90000003)
	le.PutUint32(m.RAM[4:], 0x90000005)
	addr := uint32(0x800001ff)
	m.put(operand{'m', addr}, 4, 0x04030201)
	if m.RAM[2047] != 1 || !bytes.Equal(m.RAM[2560:2563], []byte{2, 3, 4}) || m.read(addr, 4) != 0x04030201 {
		t.Fatal("cross-page write")
	}
	le.PutUint32(m.RAM[4:], 0x10000005)
	func() {
		defer func() {
			f, ok := recover().(pageFault)
			if !ok || f.va != addr+1 || !f.write {
				t.Fatal("expected write fault on second page", f)
			}
		}()
		m.put(operand{'m', addr}, 4, 0)
	}()
	if m.RAM[2047] != 1 {
		t.Fatal("partial cross-page write")
	}
	m.pageTables[4] = 0xfffffff0
	if _, err := m.readRAM(addr, 4, true); err == nil {
		t.Fatal("invalid diagnostic translation succeeded")
	}
}

func TestMassbusMappedDMA(t *testing.T) {
	data := make([]byte, 1024)
	copy(data[512:], []byte("abcd"))
	b := &massbus{media: bytes.NewReader(data), control: 4, va: 510, count: 0xfffc, address: 1}
	b.pages[0], b.pages[1] = 0x80000002, 0x80000004
	m := &Machine{RAM: make([]byte, 4096)}
	b.write(m, 0x400, 0o71)
	if !b.irq || b.count != 0 || b.va != 514 || b.address != 2 || b.lastLBN != 1 || string(m.RAM[1534:1536]) != "ab" || string(m.RAM[2048:2050]) != "cd" {
		t.Fatal("incorrect RP06 transfer", b)
	}
	b.va, b.count, b.address, b.status = 510, 0xfffc, 1, 0
	m.RAM[2049] = 'x'
	b.write(m, 0x400, 0o51)
	if b.status&0x1400 != 0x1400 || b.count != 0xffff || b.va != 513 || data[515] != 'd' {
		t.Fatalf("expected upper-byte write-check error: %+v", b)
	}
}

func TestIntervalTimerReloadAndAcknowledge(t *testing.T) {
	timer := intervalTimer{next: 0xfffffffc}
	timer.write(0, 0x51)
	timer.advance(4)
	if timer.control != 0xc1 || timer.count != 0xfffffffc {
		t.Fatal(timer)
	}
	timer.advance(9)
	if timer.control != 0x800000c1 || timer.count != 0xfffffffd {
		t.Fatal(timer)
	}
	timer.write(9, 0x800000c1)
	if timer.control != 0x41 {
		t.Fatal(timer)
	}
}

func TestFaultRestartsOperandEvaluation(t *testing.T) {
	m := &Machine{RAM: make([]byte, 1024), ipl: 31}
	m.R[0], m.R[1] = 512, 2048
	copy(m.RAM, []byte{0xd0, 0x80, 0x61}) // MOVL (R0)+,(R1)
	if err := m.Step(); err == nil || m.R[0] != 512 || m.R[pc] != 0 || m.Instructions != 0 {
		t.Fatal(err, m.R)
	}
}

func TestMachineCheckFrame(t *testing.T) {
	m := &Machine{RAM: make([]byte, 4096), ipl: 31, interruptStack: true}
	m.R[sp] = 0xf00
	m.R[pc] = 0x200
	m.R[0] = nexusBase + 3*8192 // Empty SBI slot.
	copy(m.RAM[0x200:], []byte{0xd0, 0x60, 0x51})
	le.PutUint32(m.RAM[4:], 0x301)
	status := m.status()
	if err := m.Step(); err != nil {
		t.Fatal(err)
	}
	frame := m.R[sp]
	if m.R[pc] != 0x300 || frame != 0xf00-52 || m.read(frame, 4) != 40 || m.read(frame+16, 4) != m.R[0] || m.read(frame+44, 4) != 0x200 || m.read(frame+48, 4) != status {
		t.Fatal("incorrect SBI timeout frame")
	}
}

func TestCallsRet(t *testing.T) {
	m := &Machine{RAM: make([]byte, 2048), ipl: 31}
	m.R[sp], m.R[pc], m.R[0] = 0x703, 0x100, 0x321
	copy(m.RAM[0x100:], []byte{0xfb, 0, 0x9f, 0, 2, 0, 0}) // CALLS #0,@#0x200
	le.PutUint16(m.RAM[0x200:], 0xc001)
	m.RAM[0x202] = 4
	if err := m.Step(); err != nil || m.R[pc] != 0x202 || m.psw != 0xa0 || m.R[sp]%4 != 0 {
		t.Fatal(err, m.R, m.psw)
	}
	m.R[0] = 0
	if err := m.Step(); err != nil || m.R[pc] != 0x107 || m.R[sp] != 0x703 || m.R[0] != 0x321 || m.psw != 0 {
		t.Fatal(err, m.R, m.psw)
	}
}

func TestTranslatedMoveOverlap(t *testing.T) {
	m := &Machine{RAM: make([]byte, 2048), ipl: 31}
	m.R[0], m.R[1], m.R[2] = 0x100, 0x200, 0x101
	copy(m.RAM, []byte{0x2e, 3, 0x60, 0, 0x61, 4, 0x62})
	copy(m.RAM[0x100:], []byte("abc"))
	copy(m.RAM[0x200+'a':], []byte("ABC"))
	if err := m.Step(); err != nil {
		t.Fatal(err)
	}
	if string(m.RAM[0x101:0x105]) != "ABC\x00" || !m.C || m.R[1] != 0x103 || m.R[5] != 0x105 {
		t.Fatal(m.R, m.C)
	}
}

func TestPageLengthIgnoresPCBSoftwareBits(t *testing.T) {
	m := &Machine{RAM: make([]byte, 128)}
	// MTPR R0,#P0LR then MFPR #P0LR,R1. PCB AST-level bits are outside P0LR.
	copy(m.RAM, []byte{0xda, 0x50, 9, 0xdb, 9, 0x51})
	m.R[0] = 0x040002f8
	for i := 0; i < 2; i++ {
		if err := m.Step(); err != nil {
			t.Fatal(err)
		}
	}
	if m.R[1] != 0x2f8 {
		t.Fatalf("P0LR readback %#x", m.R[1])
	}
}
