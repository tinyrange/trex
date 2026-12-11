package pdp10

import "fmt"

const timeCounterMask = 1<<12 - 1

type clock struct {
	base                [2]uint64
	interval, remaining uint64
	ticks               uint64
}

// tick advances the virtual timebase by one hardware tick. Interval
// deadlines are quantized to overflows of the 12-bit hardware counter.
func (c *clock) tick() bool {
	c.ticks++
	c.base[1]++
	if c.base[1]&signBit != 0 {
		c.base[1] &= signBit - 1
		c.base[0] = (c.base[0] + 1) & wordMask
	}
	if c.interval == 0 || c.base[1]&timeCounterMask != 0 {
		return false
	}
	if c.remaining > 1<<12 {
		c.remaining -= 1 << 12
		return false
	}
	c.remaining = c.interval
	return true
}

func (m *machine) timerControl(ac, address uint64) error {
	switch ac {
	case 0, 1, 2, 3, 6:
		m.writeOperand(address, m.auxiliary[ac])
	case 4:
		m.writeOperand(address, m.clock.base[0])
		m.writeOperand(address+1, m.clock.base[1]&^3)
	case 5:
		m.writeOperand(address, m.clock.interval)
	case 0o10, 0o11, 0o12, 0o13:
		m.auxiliary[ac&7] = m.readOperand(address)
	case 0o14:
		m.clock.base[0] = m.readOperand(address)
		m.clock.base[1] = m.readOperand(address+1) & (signBit - 1) &^ timeCounterMask
	case 0o15:
		m.clock.interval = m.readOperand(address) & (signBit - 1)
		m.clock.remaining = m.clock.interval
	case 0o16:
		m.auxiliary[ac&7] = m.readOperand(address) & 0o3777777
	default:
		return fmt.Errorf("unsupported KS10 workspace function %o", ac)
	}
	return nil
}
