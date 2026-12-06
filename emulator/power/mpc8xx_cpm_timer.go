package power

// MPC860 User's Manual, section 17.2. The local clock advances four
// independently programmable counters when their internal clocks are selected.
type mpc8xxCPMTimers struct {
	control uint16
	timers  [4]mpc8xxCPMTimer
}

type mpc8xxCPMTimer struct {
	mode, reference, capture, counter, event uint16
	last, phase                              uint64
	request                                  bool
}

func (t *mpc8xxCPMTimer) advance(now uint64, control uint16) {
	clock := (t.mode >> 1) & 3
	if control&3 != 1 || t.mode&1 != 0 || clock == 0 || clock == 3 {
		t.last = now
		return
	}
	// The Cisco 2600 board supplies a 40 MHz system clock. A /16 input
	// clock, or the prescaler, lengthens the time between counter ticks.
	divisor := uint64(t.mode>>8) + 1
	if clock == 2 {
		divisor *= 16
	}
	// 512 MHz Trex ticks give an exact 64:5 ratio to a 40 MHz clock.
	elapsed := (now-t.last)*5 + t.phase
	t.last = now
	denominator := 64 * divisor
	ticks := elapsed / denominator
	t.phase = elapsed % denominator
	if ticks == 0 {
		return
	}
	untilMatch := uint64(uint16(t.reference - t.counter))
	if untilMatch == 0 {
		untilMatch = 1 << 16
	}
	if ticks < untilMatch {
		t.counter += uint16(ticks)
		return
	}
	if t.event&2 == 0 && t.mode&0x10 != 0 {
		t.request = true
	}
	t.event |= 2
	if t.mode&8 == 0 {
		t.counter += uint16(ticks)
		return
	}
	period := uint64(t.reference)
	if period == 0 {
		period = 1 << 16
	}
	t.counter = uint16((ticks - untilMatch) % period)
}

func (t *mpc8xxCPMTimers) access(now, offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if offset == 0x980 && size == 2 {
		if write {
			previous := t.control
			t.control = uint16(value)
			for i := range t.timers {
				timer := &t.timers[i]
				timer.advance(now, previous>>uint(i*4))
				reset := uint16(1) << uint(i*4)
				if previous&reset != 0 && t.control&reset == 0 {
					*timer = mpc8xxCPMTimer{last: now}
				}
			}
		}
		return uint64(t.control), true
	}
	if offset < 0x990 || offset >= 0x9b8 || offset&1 != 0 {
		return 0, false
	}
	if size == 4 && offset&3 == 0 {
		high, _ := t.access(now, offset, 2, write, value>>16)
		low, _ := t.access(now, offset+2, 2, write, value&0xffff)
		return high<<16 | low, true
	}
	if size != 2 {
		return 0, false
	}
	if offset >= 0x9b0 {
		i := (offset - 0x9b0) / 2
		timer := &t.timers[i]
		timer.advance(now, t.control>>uint(i*4))
		if write {
			timer.event &^= uint16(value) & 3
		}
		return uint64(timer.event), true
	}
	base := offset - 0x990
	i := base/16*2 + base/2%2
	timer := &t.timers[i]
	timer.advance(now, t.control>>uint(i*4))
	var register *uint16
	switch base / 4 % 4 {
	case 0:
		register = &timer.mode
	case 1:
		register = &timer.reference
	case 2:
		return uint64(timer.capture), true
	case 3:
		register = &timer.counter
	}
	if write {
		*register = uint16(value)
		timer.last, timer.phase = now, 0
	}
	return uint64(*register), true
}

func (t *mpc8xxCPMTimers) poll(now uint64, p *mpc8xxCPIC) {
	vectors := [4]uint{0x19, 0x12, 0x0c, 0x07}
	for i := range t.timers {
		timer := &t.timers[i]
		timer.advance(now, t.control>>uint(i*4))
		if timer.request {
			p.pending |= 1 << vectors[i]
			timer.request = false
		}
	}
}
