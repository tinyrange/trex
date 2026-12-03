package sun386i

import "testing"

func TestUnpopulatedDisplaySlotTimeout(t *testing.T) {
	m := &Machine{systemControl: 0xc0}
	if _, err := m.Read(0xa0400000, 1, false); err != nil || m.systemControl != 0x86c0 || !m.busNMI {
		t.Fatal("color slot read", m.systemControl, m.busNMI, err)
	}
	m.busNMI = false
	if err := m.Write(0xf8000000, 2, 0x40); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(0xa0200000, 2, 1); err != nil || m.systemControl != 0x8e40 || m.busNMI {
		t.Fatal("masked mono slot write", m.systemControl, m.busNMI, err)
	}
	if err := m.Write(0xf8000000, 2, 0); err != nil || m.systemControl != 0 {
		t.Fatal("clear timeout", m.systemControl, err)
	}
}
