package power

import (
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestMPC860PhysicalAliasSurvivesRelocationChange(t *testing.T) {
	for _, jit := range []bool{false, true} {
		m := NewMachine(Config{Memory: 0x4000, PVR: 0x00500202})
		m.SetJIT(jit)
		c := m.CPUs[0]
		const alias = 0x80000000
		window := TranslationWindow{Effective: alias, Real: 0, Size: 0x4000, Write: true, Execute: true, PhysicalAlias: true}
		if err := m.MapWindow(window); err != nil {
			t.Fatal(err)
		}
		for index, instruction := range []uint32{
			0x38001002, // li r0,ME|RI
			0x7c000124, // mtmsr r0
			0x90640100, // stw r3,0x100(r4)
			0x80a40100, // lwz r5,0x100(r4)
		} {
			binary.BigEndian.PutUint32(m.Mem[index*4:], instruction)
		}
		c.PC, c.MSR, c.GPR[3], c.GPR[4] = alias, MSRIR|MSRDR, 0x12345678, alias
		stop, err := m.Run(4)
		if err != nil || stop.Kind != "budget" || c.PC != alias+16 ||
			c.MSR != MSRME|MSRRI || c.GPR[5] != 0x12345678 || binary.BigEndian.Uint32(m.Mem[0x100:]) != 0x12345678 {
			t.Fatalf("jit %v: stop %+v, err %v, cpu %v, r5 %#x", jit, stop, err, c, c.GPR[5])
		}
	}
}

func TestMPC860ExceptionFetchAndReturnThroughROM(t *testing.T) {
	m := NewMachine(Config{Memory: 0x4000, PVR: 0x00500202})
	c := m.CPUs[0]
	const base = 0xfff00000
	const vector = base + VecSystemCall
	checkpoint := m.Checkpoint()
	image := &starfile.Bytes{Data: make([]byte, 0x1000)}
	binary.BigEndian.PutUint32(image.Data[VecSystemCall:], 0x3860002a)   // li r3,42
	binary.BigEndian.PutUint32(image.Data[VecSystemCall+4:], 0x4c000064) // rfi
	if err := m.MapROM(base, image); err != nil {
		t.Fatal(err)
	}
	image.Data[VecSystemCall] = 0
	binary.BigEndian.PutUint32(m.Mem, 0x44000002) // sc
	c.MSR = MSRME | MSRRI | msr8xxIP
	stop, err := m.Run(1)
	if err != nil || stop.Kind != "interrupt" || c.PC != vector || c.SRR0 != 4 || c.MSR != MSRME|msr8xxIP {
		t.Fatalf("exception: stop %+v, err %v, cpu %v", stop, err, c)
	}
	if got, ok := c.Load(vector, 4); !ok || got != 0x3860002a {
		t.Fatalf("ROM read: %#x, %v", got, ok)
	}
	stop, err = m.Run(2)
	if err != nil || stop.Kind != "budget" || c.GPR[3] != 42 || c.PC != 4 || c.MSR != MSRME|MSRRI|msr8xxIP {
		t.Fatalf("return: stop %+v, err %v, cpu %v, r3 %#x", stop, err, c, c.GPR[3])
	}
	if c.Store(vector, 4, 0) {
		t.Fatal("ROM accepted a CPU write")
	}
	if err := m.Restore(checkpoint); err != nil || m.romBytes(vector, 4) != nil {
		t.Fatalf("restoring before ROM mapping: %v", err)
	}
}
