package power

import (
	"encoding/binary"
	"testing"
)

// TestNativeHypercalls checks declarative responses and their fallback to
// the scripted handler outside the declared contract.
func TestNativeHypercalls(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, MIPS: 100})
	m.StopAllInterrupts = false
	scripted := 0
	m.Hypercall = func(c *CPU) error { scripted++; c.GPR[3] = 99; return nil }
	const fill, cede = 0x1001, 0x1002
	if err := m.SetNativeHypercall(fill, &NativeHypercall{GPRs: []RegisterValue{{3, 0}},
		ZeroFill: &ZeroFill{Address: 5, Length: 6, AddressMask: 1<<60 - 1, Align: 4, Limit: 256}}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetNativeHypercall(cede, &NativeHypercall{GPRs: []RegisterValue{{3, 0}}, MSRSet: MSREE, Wait: true, ScriptEvery: 3}); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	sc := func(token, r5, r6 uint64) {
		binary.BigEndian.PutUint32(m.Mem[0x1000:], 0x44000022) // sc 1
		c.PC, c.MSR, c.Waiting = 0x1000, MSRSF|MSRME, false
		c.GPR[3], c.GPR[5], c.GPR[6] = token, r5, r6
		if r := c.Step(); r != nil {
			t.Fatalf("stop %v", r)
		}
	}
	copy(m.Mem[0x4000:], "abcdefgh")
	sc(fill, 1<<63|0x4000, 7)
	if c.GPR[3] != 0 || string(m.Mem[0x4000:0x4008]) != "\x00\x00\x00\x00efgh" || scripted != 0 || c.PC != 0x1004 {
		t.Fatalf("zero fill: r3 %d memory %q scripted %d pc %x", c.GPR[3], m.Mem[0x4000:0x4008], scripted, c.PC)
	}
	sc(fill, 0x4000, 512) // over the limit: the script decides
	if c.GPR[3] != 99 || scripted != 1 {
		t.Fatalf("limit fallback: r3 %d scripted %d", c.GPR[3], scripted)
	}
	sc(cede, 0, 0)
	if c.GPR[3] != 0 || c.MSR&MSREE == 0 || !c.Waiting || scripted != 1 {
		t.Fatalf("cede: r3 %d msr %x waiting %v scripted %d", c.GPR[3], c.MSR, c.Waiting, scripted)
	}
	sc(cede, 0, 0)
	sc(cede, 0, 0) // every third call is scripted
	if scripted != 2 {
		t.Fatalf("script_every: scripted %d", scripted)
	}
	if got := m.HypercallCounts(); got[fill] != 2 || got[cede] != 3 {
		t.Fatalf("counts %v", got)
	}
}

func TestNativeHypercallWake(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, CPUs: 4, MIPS: 100})
	m.StopAllInterrupts = false
	const prod = 0x1003
	scripted := 0
	m.Hypercall = func(c *CPU) error { scripted++; c.GPR[3] = 99; return nil }
	if err := m.SetNativeHypercall(prod, &NativeHypercall{GPRs: []RegisterValue{{3, 0}}, Wake: &WakeCPU{Index: 4, Limit: 3}}); err != nil {
		t.Fatal(err)
	}
	c, target := m.CPUs[0], m.CPUs[2]
	sc := func(index uint64) {
		binary.BigEndian.PutUint32(m.Mem[0x1000:], 0x44000022) // sc 1
		c.PC, c.MSR = 0x1000, MSRSF|MSRME
		c.GPR[3], c.GPR[4] = prod, index
		if r := c.Step(); r != nil {
			t.Fatalf("stop %v", r)
		}
	}
	target.Waiting = true
	sc(2)
	if target.Waiting || c.GPR[3] != 0 || scripted != 0 {
		t.Fatalf("native wake: waiting %v r3 %x scripted %d", target.Waiting, c.GPR[3], scripted)
	}
	target.Waiting = true
	sc(3) // beyond the declared limit: the script decides
	if scripted != 1 || c.GPR[3] != 99 || !target.Waiting {
		t.Fatalf("out-of-contract wake: scripted %d r3 %x", scripted, c.GPR[3])
	}
	if err := m.SetNativeHypercall(prod, &NativeHypercall{Wake: &WakeCPU{Index: 32}}); err == nil {
		t.Fatal("wake register 32 accepted")
	}
}

// TestIdleSkip checks that a yielding idle loop reaches its decrementer
// deadline without retiring idle instructions, only after a servicing yield
// reaches the scripted handler, and that an interrupt presented by that
// handler is taken instead of skipping.
func TestIdleSkip(t *testing.T) {
	const yield = 0x77
	var limit, after uint64
	setup := func(skip bool, present bool) (*Machine, *int) {
		m := machineWith(t,
			dForm(14, 3, 0, yield), // li r3,yield
			sc1,                    // sc 1
			branch(-8, false),      // b 0x1000
		)
		m.cfg.MIPS = 100
		scripted := 0
		m.Hypercall = func(c *CPU) error {
			scripted++
			c.GPR[3] = 0
			if present {
				c.SetExternalInterrupt(true)
			}
			c.Yield()
			return nil
		}
		if err := m.SetNativeHypercall(yield, &NativeHypercall{GPRs: []RegisterValue{{3, 0}}, Yield: true, ScriptEvery: 64}); err != nil {
			t.Fatal(err)
		}
		c := m.CPUs[0]
		c.MSR = MSRSF | MSRME | MSREE
		c.SetDEC(1000000)
		m.SetIdleSkip(skip, limit, after)
		return m, &scripted
	}
	m, _ := setup(false, false)
	deadline := m.CPUs[0].decAt
	r := runUntilStop(t, m, 10000000)
	spun := m.Instructions()
	if r.Kind != "interrupt" || m.CPUs[0].PC != VecDecrementer || spun < 100000 {
		t.Fatalf("without skipping: stop %v pc %x after %d instructions", r, m.CPUs[0].PC, spun)
	}
	m, scripted := setup(true, false)
	if r = runUntilStop(t, m, 10000000); r.Kind != "idle-skip" {
		t.Fatalf("skipping: first stop %v", r)
	}
	r = runUntilStop(t, m, 10000000)
	rounds, ticks := m.IdleSkips()
	if r.Kind != "interrupt" || m.CPUs[0].PC != VecDecrementer || m.Instructions() > 64 || rounds != 1 || *scripted != 1 {
		t.Fatalf("skipping: stop %v pc %x after %d instructions, %d rounds, %d scripted", r, m.CPUs[0].PC, m.Instructions(), rounds, *scripted)
	}
	if tb := int64(m.TB()); tb < deadline || tb > deadline+64 || ticks == 0 {
		t.Fatalf("skipping: time base %d for deadline %d (%d ticks skipped)", tb, deadline, ticks)
	}
	// A limit splits the wait into bounded skips that each reach the idle
	// loop again.
	limit = 100000
	m, _ = setup(true, false)
	stops := 0
	for {
		r = runUntilStop(t, m, 10000000)
		if r.Kind != "idle-skip" {
			break
		}
		stops++
	}
	if rounds, ticks := m.IdleSkips(); r.Kind != "interrupt" || m.CPUs[0].PC != VecDecrementer || stops != 10 || rounds != 10 || ticks > 10*limit {
		t.Fatalf("limited skipping: stop %v pc %x, %d stops, %d rounds, %d ticks", r, m.CPUs[0].PC, stops, rounds, ticks)
	}
	limit = 0
	// after: idle rounds keep executing until that many have passed.
	after = 50
	m, scripted = setup(true, false)
	if r = runUntilStop(t, m, 10000000); r.Kind != "idle-skip" || *scripted != 1 || m.Instructions() < 3*after || m.Instructions() > 3*(after+3) {
		t.Fatalf("after: stop %v after %d instructions, %d scripted", r, m.Instructions(), *scripted)
	}
	after = 0
	m, scripted = setup(true, true)
	r = runUntilStop(t, m, 10000000)
	if rounds, _ := m.IdleSkips(); r.Kind != "interrupt" || m.CPUs[0].PC != VecExternal || rounds != 0 || *scripted != 1 {
		t.Fatalf("serviced interrupt: stop %v pc %x, %d rounds, %d scripted", r, m.CPUs[0].PC, rounds, *scripted)
	}
}
