package power

// In the Cisco profile, a 40 MHz system clock divided by 16 supplies the
// time base and decrementer (MPC860 User's Manual, clock-source selection).
// Trex schedules deadlines against its 512 MHz machine clock.
func mpc8xxClockTicks(machineTicks uint64) uint64 {
	return machineTicks/1024*5 + machineTicks%1024*5/1024
}

func mpc8xxClockDeadline(cpuTicks uint64) int64 {
	return int64(cpuTicks/5*1024 + (cpuTicks%5*1024+4)/5)
}

func (c *CPU) setMPC8xxDEC(value uint32) {
	now := c.m.TB()
	old := uint32(c.DEC())
	c.legacyDECZero = int64(mpc8xxClockTicks(now)) + int64(value)
	if c.decAt > int64(now) {
		c.decAt = mpc8xxClockDeadline(uint64(c.legacyDECZero) + 1)
		if old < 1<<31 && value >= 1<<31 {
			c.decAt = int64(now)
		}
	}
}
