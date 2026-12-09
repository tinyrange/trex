package power

// The iMac's 66 2/3 MHz bus supplies the 750 time base and decrementer at
// one quarter of the bus rate, or 25 ticks per 768 ticks of the machine clock.
func (m *Machine) usesIMacClock() bool {
	return m.grackle != nil && m.grackle.paddington != nil
}

func (m *Machine) legacyClockTicks() uint64 {
	ticks := m.TB()
	if m.usesIMacClock() {
		return ticks/768*25 + ticks%768*25/768
	}
	return ticks
}

func (m *Machine) legacyClockDeadline(ticks uint64) int64 {
	if m.usesIMacClock() {
		return int64(ticks/25*768 + (ticks%25*768+24)/25)
	}
	return int64(ticks)
}

func (c *CPU) imacTimeBase() uint64 {
	return c.m.legacyClockTicks() + c.timeBaseOffset
}

func (c *CPU) writeIMacTimeBase(upper bool, word uint32) {
	current := c.imacTimeBase()
	if upper {
		current = current&0xffffffff | uint64(word)<<32
	} else {
		current = current&0xffffffff00000000 | uint64(word)
	}
	c.timeBaseOffset = current - c.m.legacyClockTicks()
}
