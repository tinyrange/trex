package sparc

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func instructions(t *testing.T, words ...uint32) cpu.Memory {
	t.Helper()
	code := make([]byte, 4*len(words))
	for i, v := range words {
		binary.BigEndian.PutUint32(code[4*i:], v)
	}
	m := cpu.NewAddressSpace(4096)
	if err := m.Map(0, code, cpu.Read|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCallDelayAndWindowOverlap(t *testing.T) {
	m := instructions(t,
		0x40000004, // CALL 16
		0x9010202a, // MOV 42,%o0 (delay)
		0x30800006, // BA,a 32
		0x90102000, // annulled
		0x9de3bfa0, // SAVE %sp,-96,%sp
		0xb0062001, // ADD %i0,1,%i0
		0x81c7e008, // RET
		0x81e80000, // RESTORE (delay)
	)
	c := New()
	c.write(14, 512)
	for _, pc := range []uint32{0, 4, 16, 20, 24, 28, 8} {
		if c.pc != pc {
			t.Fatalf("PC %x want %x", c.pc, pc)
		}
		if _, err := c.Step(m); err != nil {
			t.Fatal(err)
		}
	}
	if c.pc != 32 || *c.reg(8) != 43 || *c.reg(14) != 512 || c.psr&31 != 0 {
		t.Fatalf("state after return: pc=%x o0=%x sp=%x psr=%x", c.pc, *c.reg(8), *c.reg(14), c.psr)
	}
}

func TestWindowOverflowPreservesFaultingPCPair(t *testing.T) {
	m := instructions(t, 0x9de3bfa0)
	c := New()
	c.tbr = 0x1000
	c.wim = 1 << 7
	c.npc = 0x200
	if _, err := c.Step(m); err != nil {
		t.Fatal(err)
	}
	if c.pc != 0x1050 || c.npc != 0x1054 || c.psr&31 != 7 || c.psr&trapsEnabled != 0 || *c.reg(17) != 0 || *c.reg(18) != 0x200 {
		t.Fatalf("overflow trap lost branch delay state: %+v", c)
	}
}

func TestMultiplyStepUsesPreviousYAndConditionCodes(t *testing.T) {
	const mulscc = 0x80000000 | 3<<25 | 0x24<<19 | 1<<14 | 2
	m := instructions(t, mulscc, mulscc)
	c := New()
	c.write(1, 3)
	c.write(2, 0x7fffffff)
	c.y = 1
	c.psr |= 1 << 23 // N xor V supplies the upper shift bit.
	if _, err := c.Step(m); err != nil {
		t.Fatal(err)
	}
	if got := *c.reg(3); got != 0 || c.y != 0x80000000 || c.psr>>20&15 != 5 {
		t.Fatalf("first multiply step: rd=%#x Y=%#x icc=%#x", got, c.y, c.psr>>20&15)
	}
	if _, err := c.Step(m); err != nil {
		t.Fatal(err)
	}
	if got := *c.reg(3); got != 1 || c.y != 0xc0000000 || c.psr>>20&15 != 0 {
		t.Fatalf("second multiply step: rd=%#x Y=%#x icc=%#x", got, c.y, c.psr>>20&15)
	}
}

func TestSingleAddDirectedRounding(t *testing.T) {
	// 1 + 2^-24 is exactly halfway between two consecutive binary32 values.
	const fadds = 0x81a00000 | 3<<25 | 1<<14 | 0x41<<5 | 2
	m := instructions(t, fadds)
	for _, tc := range []struct{ direction, want uint32 }{{0, 0x3f800000}, {1, 0x3f800000}, {2, 0x3f800001}, {3, 0x3f800000}} {
		c := New()
		c.psr |= 1 << 12
		c.fsr = tc.direction << 30
		c.floating[1], c.floating[2] = 0x3f800000, 0x33800000
		if _, err := c.Step(m); err != nil {
			t.Fatal(err)
		}
		if c.floating[3] != tc.want || c.fsr&0x3ff != 0x21 {
			t.Errorf("rounding mode %d: result=%#x fsr=%#x", tc.direction, c.floating[3], c.fsr)
		}
	}
}
