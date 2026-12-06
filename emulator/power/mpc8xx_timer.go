package power

// MPC860 User's Manual, sections 10.9 and 10.11. Trex's virtual clock
// is measured in 512 MHz ticks. The board timer uses a 32.768 kHz source.
type mpc8xxTimer struct {
	tbControl, pitControl uint16
	pitReload, clock      uint32
	pitDeadline           uint64
}

const (
	pitEnable = 1
	pitIRQ    = 4
	pitStatus = 0x80
)

func (t *mpc8xxTimer) pitTick() uint64 {
	divisor := uint64(4)
	if t.clock&(1<<24) != 0 {
		divisor = 512
	}
	return 512000000 * divisor / 32768
}

func (t *mpc8xxTimer) period() uint64 {
	return (uint64(t.pitReload>>16) + 1) * t.pitTick()
}

func (t *mpc8xxTimer) poll(c *CPU, siu *mpc8xxSIU) {
	now := c.m.TB()
	if t.pitDeadline != 0 && now >= t.pitDeadline {
		t.pitControl |= pitStatus
		period := t.period()
		t.pitDeadline += ((now-t.pitDeadline)/period + 1) * period
	}
	siu.timerInputs = 0
	if t.pitControl&(pitStatus|pitIRQ) == pitStatus|pitIRQ {
		for level := range 8 {
			if t.pitControl&(0x8000>>level) != 0 {
				siu.timerInputs |= 0x40000000 >> (2 * level)
			}
		}
	}
	siu.update(c)
}

func (t *mpc8xxTimer) access(c *CPU, siu *mpc8xxSIU, offset uint64, size int, write bool, value uint64) (uint64, bool) {
	t.poll(c, siu)
	now := c.m.TB()
	switch {
	case offset == 0x200 && size == 2:
		if write {
			t.tbControl = uint16(value)
		}
		return uint64(t.tbControl), true
	case offset == 0x240 && size == 2:
		if write {
			previous := t.pitControl
			status := previous & pitStatus &^ uint16(value)
			t.pitControl = uint16(value)&(0xff00|7) | status
			switch {
			case t.pitControl&pitEnable == 0:
				t.pitDeadline = 0
			case previous&pitEnable == 0:
				t.pitDeadline = now + t.period()
			}
			t.poll(c, siu)
		}
		return uint64(t.pitControl), true
	case offset == 0x244 && size == 4:
		if write {
			t.pitReload = uint32(value) & 0xffff0000
			if t.pitControl&pitEnable != 0 {
				t.pitDeadline = now + t.period()
			}
		}
		return uint64(t.pitReload), true
	case offset == 0x248 && size == 4:
		if t.pitDeadline == 0 {
			return uint64(t.pitReload), true
		}
		return (t.pitDeadline - now - 1) / t.pitTick() << 16, true
	case offset == 0x280 && size == 4:
		if write {
			t.clock = uint32(value)
		}
		return uint64(t.clock), true
	}
	return 0, false
}
