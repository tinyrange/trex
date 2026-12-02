package power

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestSegmentRegisterTransfers(t *testing.T) {
	for _, pvr := range []uint32{0x10000, 0x30000} {
		m := NewMachine(Config{Memory: 1 << 20, PVR: pvr})
		c := m.CPUs[0]
		c.GPR[3] = 0x12345678abcdef01
		c.GPR[5] = 0x70004000
		c.exec31(xForm(3, 7, 0, 210, false))
		c.exec31(xForm(4, 0, 5, 659, false))
		if c.GPR[4] != 0xabcdef01 {
			t.Fatalf("PVR %x indexed read %x", pvr, c.GPR[4])
		}
		c.GPR[3] = 42
		c.exec31(xForm(3, 0, 5, 242, false))
		c.exec31(xForm(4, 7, 0, 595, false))
		if c.GPR[4] != 42 {
			t.Fatalf("PVR %x direct read %x", pvr, c.GPR[4])
		}
		c.MSR |= MSRPR
		c.GPR[3] = 7
		c.exec31(xForm(3, 7, 0, 210, false))
		if c.segmentRegisters[7] != 42 || c.PC != VecProgram || c.SRR1&ProgPrivileged == 0 {
			t.Fatal("problem-state segment write")
		}
	}
}

func Test603BlockTranslation(t *testing.T) {
	m := NewMachine(Config{Memory: 2 << 20, PVR: 0x30000})
	c := m.CPUs[0]
	c.MSR = MSRDR | MSRIR
	c.mtspr(536, 0x80000002)
	c.mtspr(537, 0x00020002)
	m.Mem[0x20007] = 7
	m.Mem[0x40007] = 9
	address := uint64(0x80000007)
	if val, ok := c.Load(address, 1); !ok || val != 7 {
		t.Fatal("DBAT load", val, ok)
	}
	c.mtspr(537, 0x00040001)
	if val, ok := c.Load(address, 1); !ok || val != 9 {
		t.Fatal("stale DBAT translation", val, ok)
	}
	if _, err := c.Translate(address, false, accessWrite); err == nil {
		t.Fatal("write to read-only DBAT")
	}
	if _, err := c.Translate(address, true, accessExec); err == nil {
		t.Fatal("DBAT used for fetch")
	}
	c.MSR |= MSRPR
	if _, err := c.Translate(address, false, accessRead); err == nil {
		t.Fatal("user accessed supervisor block")
	}
}

func Test601SecondaryHashedPage(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x10000})
	c := m.CPUs[0]
	c.MSR = MSRDR | MSRIR
	c.SPR[25] = 0x10000
	c.segmentRegisters[2] = 0x20000042 // Kp = 1
	const ea = 0x20009040
	const group = 0x10000 + ((^(0x42 ^ 9))&1023)*64
	binary.BigEndian.PutUint32(m.Mem[group+8:], 0x80000000|0x42<<7|0x40)
	flags := m.Mem[group+12 : group+16]
	binary.BigEndian.PutUint32(flags, 0x42002)
	if r, err := c.Translate(ea, true, accessExec); err != nil || r != 0x42040 {
		t.Fatal(r, err)
	}
	if binary.BigEndian.Uint32(flags) != 0x42002 {
		t.Fatal("inspection changed PTE")
	}
	if _, ok := c.Load(ea, 4); !ok || binary.BigEndian.Uint32(flags) != 0x42102 {
		t.Fatal("read did not reference PTE")
	}
	if !c.Store(ea, 4, 0xaabbccdd) || binary.BigEndian.Uint32(flags) != 0x42182 || binary.BigEndian.Uint32(m.Mem[0x42040:]) != 0xaabbccdd {
		t.Fatal("first store did not mark changed PTE")
	}
	binary.BigEndian.PutUint32(flags, 0x42001)
	c.MSR |= MSRPR
	if _, err := c.Translate(ea, false, accessWrite); err == nil {
		t.Fatal("user write with Kp=1 and PP=1")
	}
}

func Test601DirectStoreUARTAndCheckpoint(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x10000})
	m.prep = &prepBoard{data: make([]byte, 4096)}
	c := m.CPUs[0]
	c.MSR = MSRDR
	c.segmentRegisters[3] = 0x87f00008
	const base = 0x30000000
	for off, value := range map[uint64]uint64{0x74: 0x34, 0x75: 2} {
		if !c.Store(base+off, 1, value) {
			t.Fatal("NVRAM index write")
		}
	}
	if !c.Store(base+0x77, 1, 0xa5) || m.prep.data[0x234] != 0xa5 {
		t.Fatal("indexed NVRAM write")
	}
	if !c.Store(base+0x3ff, 1, 0x59) {
		t.Fatal("UART scratch write")
	}
	cp := m.Checkpoint()
	if !c.Store(base+0x3ff, 1, 0x3b) || !c.Store(base+0x77, 1, 0xff) {
		t.Fatal("second write")
	}
	if err := m.Restore(cp); err != nil {
		t.Fatal(err)
	}
	for off, want := range map[uint64]uint64{0x77: 0xa5, 0x3ff: 0x59} {
		if v, ok := m.CPUs[0].Load(base+off, 1); !ok || v != want {
			t.Fatal(off, v, ok)
		}
	}
}
func Test601DecrementerAcknowledgement(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x10000})
	c := m.CPUs[0]
	c.MSR = MSREE
	c.SetDEC(2)
	m.tbOffset += 3
	c.deliverPending()
	if c.PC != VecDecrementer || c.MSR&MSRSF != 0 || c.DEC() != 0xffffffff {
		t.Fatal("decrementer entry", c.PC, c.MSR, c.DEC())
	}
	c.exec19(0x4c000064)
	c.PC = c.nextPC
	c.deliverPending()
	if c.PC == VecDecrementer || c.MSR != MSREE {
		t.Fatal("timer immediately retriggered after rfi")
	}
}

func Test601FloatingPointStatus(t *testing.T) {
	c := NewMachine(Config{Memory: 1 << 20, PVR: 0x10000}).CPUs[0]
	c.MSR |= MSRFP
	c.arithmetic601(1, 25, math.SmallestNonzeroFloat64, .25, 0)
	if c.FPSCR&(fpsUX|fpsXX|fpsFI) != fpsUX|fpsXX|fpsFI || c.FPR[0] != 0 {
		t.Fatal("inexact underflow", c.FPSCR)
	}
	c.arithmetic601(1, 18, math.MaxFloat64, .25, 0)
	if c.FPSCR&fpsOX == 0 || c.CR>>24&1 != 1 {
		t.Fatal("record form overflow", c.FPSCR, c.CR)
	}
	c.arithmetic601(1, 18, math.Inf(1), math.Inf(1), 0)
	if c.FPSCR != 0xba411000 || !math.IsNaN(math.Float64frombits(c.FPR[0])) {
		t.Fatalf("invalid divide after overflow and underflow: %08x", c.FPSCR)
	}
}

func Test601StringCompareAndCacheBlock(t *testing.T) {
	for _, jit := range []bool{false, true} {
		m := NewMachine(Config{Memory: 1 << 20, PVR: 0x10100})
		if jit && !m.SetJIT(true) {
			continue
		}
		m.SetJIT(jit)
		c := m.CPUs[0]
		c.PC = 0x1000
		c.GPR[3], c.GPR[4], c.GPR[6] = 0x250c, 0x2000, 0x204f
		copy(m.Mem[0x2000:], "phase = %d")
		for i := 0x2020; i < 0x2080; i++ {
			m.Mem[i] = 0x55
		}
		for i, insn := range []uint32{
			xForm(3, 1, 0, 467, false),  // mtxer r3
			xForm(8, 0, 4, 277, true),   // lscbx. r8,0,r4
			xForm(0, 0, 6, 1014, false), // dcbz 0,r6
		} {
			binary.BigEndian.PutUint32(m.Mem[0x1000+4*i:], insn)
		}
		if _, err := m.Run(3); err != nil {
			t.Fatal(err)
		}
		if c.XER != 0x2509 || c.CR>>28 != 2 || byte(c.GPR[10]>>24) != '%' {
			t.Fatalf("jit %t, XER %#x, CR %#x, r10 %#x", jit, c.XER, c.CR, c.GPR[10])
		}
		for i := 0x2020; i < 0x2080; i++ {
			var want byte = 0x55
			if i >= 0x2040 && i < 0x2060 {
				want = 0
			}
			if m.Mem[i] != want {
				t.Fatalf("jit %t, dcbz at %#x: got %#x", jit, i, m.Mem[i])
			}
		}
	}
}

func Test601MultiplyMQ(t *testing.T) {
	c := NewMachine(Config{Memory: 1 << 20, PVR: 0x10100}).CPUs[0]
	c.GPR[4], c.GPR[5] = 0x7fffffff, 2
	c.exec31(xForm(3, 4, 5, 619, true))
	if c.GPR[3] != 0 || c.SPR[0] != 0xfffffffe || c.CR>>28 != 9 || c.XER&XEROV == 0 {
		t.Fatalf("mulo. r3=%x MQ=%x CR=%x XER=%x", c.GPR[3], c.SPR[0], c.CR, c.XER)
	}
	c.GPR[4] = 0xffffffff
	c.exec31(xForm(3, 4, 5, 619, true))
	if c.GPR[3] != 0xffffffff || c.SPR[0] != 0xfffffffe || c.XER&XEROV != 0 || c.XER&XERSO == 0 {
		t.Fatal("negative product or sticky SO")
	}
}

func Test601WordCarryAcrossAddressBoundary(t *testing.T) {
	for _, jit := range []bool{false, true} {
		m := NewMachine(Config{Memory: 1 << 20, PVR: 0x10100})
		if jit && !m.SetJIT(true) {
			continue
		}
		m.SetJIT(jit)
		c := m.CPUs[0]
		c.PC = 0x1000
		c.GPR[29], c.GPR[7], c.GPR[31] = 0xffffffffd00258e0, 0xd0026000, 0x1ded8
		// AIX computes min(bytes to next page, BSS length) with carry.
		for i, w := range []uint32{0x7d3d3810, 0x7ce9f810, 0x7d1ff910, 0x7ce74038, 0x7c893815} {
			binary.BigEndian.PutUint32(m.Mem[0x1000+i*4:], w)
		}
		if _, err := m.Run(5); err != nil {
			t.Fatal(err)
		}
		if uint32(c.GPR[4]) != 0x720 {
			t.Fatalf("JIT %t, bss clear length %#x", jit, c.GPR[4])
		}
	}
}

func Test601DirectedRoundingForDigitExtraction(t *testing.T) {
	c := NewMachine(Config{Memory: 1 << 20, PVR: 0x10100}).CPUs[0]
	c.MSR |= MSRFP
	// mtfsfi 7,1 selects truncation. Using a 2^52 bias, extract the
	// integer part of 0.6 as a decimal formatter does before scaling.
	c.exec63(63<<26 | 7<<23 | 1<<12 | 134<<1)
	c.FPR[1], c.FPR[2] = math.Float64bits(1<<52), math.Float64bits(0.6)
	c.exec63(63<<26 | 3<<21 | 1<<16 | 2<<11 | 21<<1)
	if c.FPR[3] != c.FPR[1] || c.FPSCR&3 != 1 {
		t.Fatalf("truncating add returned %x, FPSCR %x", c.FPR[3], c.FPSCR)
	}
	c.exec63(63<<26 | 7<<23 | 134<<1)
	c.exec63(63<<26 | 3<<21 | 1<<16 | 2<<11 | 21<<1)
	if c.FPR[3] != c.FPR[1]+1 {
		t.Fatalf("nearest add returned %x", c.FPR[3])
	}
}
