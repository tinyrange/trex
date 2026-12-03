package sun386i

import "testing"

func Test82380PeriodicTimerLatchAndGate(t *testing.T) {
	m := Machine{}
	port := func(reg byte, v byte) {
		t.Helper()
		if ok, err := m.timerAccess(reg, &v, true); !ok || err != nil {
			t.Fatal("timer write", reg, v, err)
		}
	}
	port(0x47, 0x34)
	port(0x44, 0x34)
	port(0x44, 0x12)
	if m.nextClockEvent() != 0 {
		t.Fatal("gated timer fired")
	}
	port(0x61, 0x40)
	m.cycles = m.nextClockEvent() - 1
	m.clockEdges()
	if m.interrupts[0].request != 0 {
		t.Fatal("early edge")
	}
	port(0x47, 0) // latch before rollover
	m.cycles++
	m.clockEdges()
	if m.interrupts[0].request != 1 || m.nextClockEvent() <= m.cycles {
		t.Fatal("timer 3 period or routing")
	}
	var lo, hi byte
	m.timerAccess(0x44, &lo, false)
	m.cycles += 1000
	m.timerAccess(0x44, &hi, false)
	if uint16(lo)|uint16(hi)<<8 != 1 {
		t.Fatal("latched count", lo, hi)
	}
	port(0x61, 0)
	if m.nextClockEvent() != 0 {
		t.Fatal("gate did not stop timer")
	}
	port(0x43, 0x34)
	port(0x40, 0)
	port(0x40, 0)
	if m.timers[0].reload != 65536 {
		t.Fatal("zero reload")
	}
	m.cycles = m.nextClockEvent()
	m.clockEdges()
	if m.interrupts[1].request != 1 {
		t.Fatal("timer 0 routing")
	}
}
