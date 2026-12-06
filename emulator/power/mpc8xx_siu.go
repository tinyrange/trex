package power

import "math/bits"

// MPC860 User's Manual, section 10.5. Four registers expose the SIU's
// interleaved IRQ and internal-level interrupt inputs.
type mpc8xxSIU struct {
	mask, edge, latched, inputs, timerInputs, cpmInput uint32
	moduleConfig, dmaConfig                            uint32
}

const mpc8xxInterruptMask = uint32(0xffff0000)

func (s *mpc8xxSIU) pending() uint32 {
	return s.latched | s.inputs&^s.edge | (s.timerInputs|s.cpmInput)&0x55550000
}

func (s *mpc8xxSIU) setIRQ(c *CPU, line uint, asserted bool) {
	source := uint32(0x80000000) >> (2 * line)
	if asserted {
		if s.inputs&source == 0 {
			s.latched |= source & s.edge
		}
		s.inputs |= source
	} else {
		s.inputs &^= source
	}
	s.update(c)
}

func (s *mpc8xxSIU) update(c *CPU) {
	active := s.pending()&s.mask != 0
	if active != c.external {
		c.SetExternalInterrupt(active)
	}
}

func (s *mpc8xxSIU) access(c *CPU, offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if offset == 0x0e && size == 2 {
		// Direct IOS handoff starts with the watchdog disabled.
		return 0, true
	}
	if size != 4 {
		return 0, false
	}
	var result uint32
	switch offset {
	case 0:
		if write {
			s.moduleConfig = uint32(value)
		}
		result = s.moduleConfig
	case 0x30:
		if write {
			s.dmaConfig = uint32(value)
		}
		result = s.dmaConfig
	case 0x10:
		if write {
			s.latched &^= uint32(value) & s.edge
		}
		result = s.pending()
	case 0x14:
		if write {
			s.mask = uint32(value) & mpc8xxInterruptMask
		}
		result = s.mask
	case 0x18:
		if write {
			s.edge = uint32(value) & 0xaaaa0000
			s.latched &= s.edge
		}
		result = s.edge
	case 0x1c:
		result = uint32(min(bits.LeadingZeros32(s.pending()&s.mask), 15)) << 26
	default:
		return 0, false
	}
	s.update(c)
	return uint64(result), true
}
