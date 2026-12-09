package power

import "testing"

func TestMESHEmptyBusSelection(t *testing.T) {
	m := newMESH()
	m.access(9, true, 2, 0) // Enable only exception interrupts.
	m.access(15, true, 1, 0)
	m.access(3, true, 1, 100)
	if lines := m.access(5, false, 0, 100); lines != 0x40 {
		t.Fatalf("arbitrating bus lines %#x, want BSY", lines)
	}
	m.access(3, true, 2, 100)
	if lines := m.access(5, false, 0, 10099); lines != 0x20 || m.interrupt() {
		t.Fatalf("selecting bus lines %#x, interrupt %v", lines, m.interrupt())
	}
	if exception := m.access(7, false, 0, 10100); exception != 1 || !m.interrupt() {
		t.Fatalf("selection timeout exception %#x, interrupt %v", exception, m.interrupt())
	}
	m.access(10, true, 2, 10100)
	if lines := m.access(5, false, 0, 10100); lines != 0 || m.interrupt() {
		t.Fatalf("released bus lines %#x, interrupt %v", lines, m.interrupt())
	}
}
