package rfe

import (
	"context"
	"testing"
	"time"
)

func TestAPICRoutedLevelInterruptAndPriority(t *testing.T) {
	raw, err := newCPU(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := raw.(*cpu)
	defer c.Close()
	reg := func(addr uint64, write bool, value uint32) uint32 {
		t.Helper()
		v, ok := c.apicMMIO(addr, 4, write, value)
		if !ok {
			t.Fatalf("unhandled APIC register %#x", addr)
		}
		return v
	}
	if reg(0xfee00020, false, 0) != 0 || reg(0xfee00030, false, 0)&255 != 0x14 {
		t.Fatal("local APIC identification")
	}
	reg(0xfec00000, true, 1)
	if reg(0xfec00010, false, 0)>>16 != 23 {
		t.Fatal("I/O APIC input count")
	}
	reg(0xfee000f0, true, 0x1ff)
	reg(0xfec00000, true, 0x10+2*14)
	reg(0xfec00010, true, 1<<15|0x51)
	if err := c.SetIRQ(14, true); err != nil {
		t.Fatal(err)
	}
	if err := c.interrupts(); err != nil {
		t.Fatal(err)
	} // IF clear: queue only.
	if reg(0xfee00220, false, 0) != 1<<17 || reg(0xfec00010, false, 0)&(1<<14) == 0 {
		t.Fatal("level interrupt not pending with remote IRR")
	}
	reg(0xfee00080, true, 0x50)
	if c.system.CR[8] != 5 {
		t.Fatal("TPR did not update CR8")
	}
	if _, ok := c.apic.take(0x50); ok {
		t.Fatal("delivered same-priority interrupt")
	}
	if v, ok := c.apic.take(0); !ok || v != 0x51 {
		t.Fatal("lost highest-priority interrupt")
	}
	reg(0xfee000b0, true, 0)
	if reg(0xfec00010, false, 0)&(1<<14) != 0 {
		t.Fatal("EOI did not release remote IRR")
	}
	if err := c.interrupts(); err != nil {
		t.Fatal(err)
	}
	if reg(0xfee00220, false, 0) != 1<<17 {
		t.Fatal("asserted line was not redelivered after EOI")
	}
}

func TestAPICTimerPeriodicAndOneShot(t *testing.T) {
	start := time.Unix(0, 0)
	a := pcAPIC{spurious: 0x1ff, initial: 100, divide: 0xb}
	if a.timerTick() != 10*time.Nanosecond {
		t.Fatal("divider by one")
	}
	a.lvt[0] = 1<<17 | 0xda
	a.timerEnd = start.Add(time.Microsecond)
	a.serviceTimer(start.Add(2500 * time.Nanosecond))
	if a.count(start.Add(2500*time.Nanosecond)) != 50 || !a.timerEnd.Equal(start.Add(3*time.Microsecond)) {
		t.Fatal("periodic deadline drift")
	}
	if v, ok := a.take(0); !ok || v != 0xda {
		t.Fatal("missing periodic interrupt")
	}
	a.eoi()
	a.lvt[0] = 0xdb
	a.serviceTimer(a.timerEnd)
	if v, ok := a.take(0); !ok || v != 0xdb || !a.timerEnd.IsZero() {
		t.Fatal("one shot did not retire")
	}
}
