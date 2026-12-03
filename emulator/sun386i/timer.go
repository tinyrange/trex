package sun386i

import "fmt"

// The Sun386i supplies the 82380's independent CLKIN at 1,193,152 Hz.
const timerHz = 1193152
const cyclesPerSecond = 4000000

type intervalTimer struct {
	access, mode                     byte
	firstByte                        byte
	secondWrite, secondRead, latched bool
	latch                            uint16
	reload, start, next              uint64
}

func (t *intervalTimer) count(now uint64) uint16 {
	if t.reload == 0 {
		return 0
	}
	elapsed := now - t.start
	phase := elapsed % t.reload
	if t.mode == 3 {
		half := (t.reload + 1) / 2
		if phase >= half {
			return uint16((t.reload &^ 1) - 2*(phase-half))
		}
		if t.reload&1 != 0 && phase != 0 {
			return uint16(t.reload + 1 - 2*phase)
		}
		return uint16(t.reload - 2*phase)
	}
	return uint16(t.reload - phase)
}

func (t *intervalTimer) read(now uint64) byte {
	count := t.count(now)
	if t.latched {
		count = t.latch
	}
	hi := t.access == 2 || t.access == 3 && t.secondRead
	if t.access == 3 {
		t.secondRead = !t.secondRead
	}
	if !t.secondRead {
		t.latched = false
	}
	if hi {
		return byte(count >> 8)
	}
	return byte(count)
}

func (t *intervalTimer) write(now uint64, v byte, gate bool) {
	n := uint64(v)
	switch t.access {
	case 2:
		n <<= 8
	case 3:
		if !t.secondWrite {
			t.firstByte = v
			t.secondWrite = true
			return
		}
		n = n<<8 | uint64(t.firstByte)
		t.secondWrite = false
	}
	if n == 0 {
		n = 65536
	}
	t.reload, t.start, t.next = n, now, 0
	if gate {
		t.next = now + n
	}
}

func (m *Machine) timerAccess(port byte, v *byte, write bool) (bool, error) {
	now := m.cycles * timerHz / cyclesPerSecond
	if port == 0x61 && write {
		for i, mask := range [2]byte{1, 0x40} {
			t := &m.timers[i+2]
			if (*v^m.timerGate)&mask != 0 {
				t.next = 0
				if *v&mask != 0 && t.reload != 0 {
					t.start, t.next = now, now+t.reload
				}
			}
		}
		m.timerGate = *v
		return true, nil
	}
	switch port {
	case 0x43, 0x47:
		if !write {
			return false, nil
		}
		index := int(*v >> 6)
		if port == 0x47 {
			index = 3
		} else if index == 3 {
			return true, fmt.Errorf("82380 timer read-back command %#x", *v)
		}
		t := &m.timers[index]
		access := *v >> 4 & 3
		if access == 0 {
			if !t.latched {
				t.latch = t.count(now)
				t.latched = true
			}
			return true, nil
		}
		mode := *v >> 1 & 7
		if mode >= 6 {
			mode -= 4
		}
		if *v&1 != 0 || mode != 2 && mode != 3 {
			return true, fmt.Errorf("82380 timer %d unsupported mode %#x", index, *v)
		}
		*t = intervalTimer{access: access, mode: mode}
	case 0x40, 0x41, 0x42, 0x44:
		index := int(port - 0x40)
		if index == 4 {
			index = 3
		}
		t := &m.timers[index]
		if write {
			t.write(now, *v, index < 2 || index == 2 && m.timerGate&1 != 0 || index == 3 && m.timerGate&0x40 != 0)
		} else {
			*v = t.read(now)
		}
	default:
		return false, nil
	}
	return true, nil
}

// The PIT outputs are edge inputs. Timer 0 drives IRQ8 and timer 3 IRQ0.
func (m *Machine) clockEdges() {
	now := m.cycles * timerHz / cyclesPerSecond
	for bank, index := range [...]int{3, 0} {
		t := &m.timers[index]
		if t.next != 0 && now >= t.next {
			m.interrupts[bank].request |= 1
			t.next += ((now-t.next)/t.reload + 1) * t.reload
		}
	}
}

func (m *Machine) nextClockEvent() uint64 {
	next := m.floppy.Deadline
	for _, index := range [...]int{0, 3} {
		t := &m.timers[index]
		if t.next == 0 {
			continue
		}
		cycle := (t.next*cyclesPerSecond + timerHz - 1) / timerHz
		if next == 0 || cycle < next {
			next = cycle
		}
	}
	return next
}
