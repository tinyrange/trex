package power

import "testing"

func TestSWIM3ControllerWithNoDrive(t *testing.T) {
	s := newSWIM3()
	if sense := s.access(7, false, 0, 0); sense != 0x0e {
		t.Fatalf("SWIM3 idle handshake = %#x", sense)
	}
	s.access(15, true, swimTimerDone|swimStepDone, 20)
	s.access(7, true, swimInterruptEnable, 20)
	s.access(1, true, 4, 20)
	if remaining := s.access(1, false, 0, 22); remaining != 2 || s.interrupt() {
		t.Fatalf("SWIM3 timer = %d, interrupt %v", remaining, s.interrupt())
	}
	s.advance(24)
	if !s.interrupt() || s.access(8, false, 0, 24) != swimTimerDone || s.interrupt() {
		t.Fatal("SWIM3 timer interrupt did not acknowledge")
	}
	s.access(9, true, 2, 24)
	s.access(7, true, swimStep, 24)
	if remaining := s.access(9, false, 0, 104); remaining != 1 || s.interrupt() {
		t.Fatalf("SWIM3 steps remaining = %d, interrupt %v", remaining, s.interrupt())
	}
	s.advance(184)
	if !s.interrupt() || s.access(6, false, 0, 184) != swimInterruptEnable || s.access(8, false, 0, 184) != swimStepDone {
		t.Fatal("SWIM3 channel did not return to idle after its step strobes")
	}
}

func TestPaddingtonReadsSWIM3OnMultiplePCILanes(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	p := newPaddington()
	const base = 0x80800000
	p.pci[0x12], p.pci[0x13] = 0x80, 0x80
	c := m.CPUs[0]
	for _, offset := range []uint64{0x15038, 0x1503c} {
		if value, ok := p.access(c, base+offset, 4, false, 0); value != 0x77777777 || !ok {
			t.Fatalf("SWIM3 read at %#x = %#x, mapped=%v", offset, value, ok)
		}
	}
	p.floppy.status = swimTimerDone
	if value, ok := p.access(c, base+0x15080, 4, false, 0); value != 0x01000000 || !ok || p.floppy.status != 0 {
		t.Fatalf("SWIM3 interrupt read returned %#x, mapped=%v, status=%#x", value, ok, p.floppy.status)
	}
}
