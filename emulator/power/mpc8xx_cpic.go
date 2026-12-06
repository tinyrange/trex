package power

import "math/bits"

// MPC860 User's Manual, chapter 34. Pending sources keep their vector
// numbers even when software changes which one gets priority.
type mpc8xxCPIC struct {
	control, pending, mask, inService uint32
	vector                            uint16
}

func (p *mpc8xxCPIC) priority(sources uint32) int {
	preferred := int(p.control>>8) & 31
	if sources&(1<<preferred) != 0 {
		return 32
	}
	return bits.Len32(sources)
}

func (p *mpc8xxCPIC) next() int {
	active := p.pending & p.mask &^ p.inService
	if p.priority(active) <= p.priority(p.inService) {
		return -1
	}
	if p.priority(active) == 32 {
		return int(p.control>>8) & 31
	}
	return bits.Len32(active) - 1
}

func (p *mpc8xxCPIC) siuInput() uint32 {
	if p.control&0x80 == 0 || p.next() < 0 {
		return 0
	}
	return 0x40000000 >> (2 * ((p.control >> 13) & 7))
}

func (p *mpc8xxCPIC) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if offset == 0x930 && size == 2 {
		if write && value&1 != 0 {
			p.vector = 0
			if next := p.next(); next >= 0 {
				p.vector = uint16(next) << 11
				p.pending &^= 1 << next
				p.inService |= 1 << next
			}
		}
		return uint64(p.vector), true
	}
	if size != 4 {
		return 0, false
	}
	switch offset {
	case 0x940:
		if write {
			p.control = uint32(value) & 0x00ffff81
		}
		return uint64(p.control), true
	case 0x944:
		if write {
			p.pending &^= uint32(value)
		}
		return uint64(p.pending), true
	case 0x948:
		if write {
			p.mask = uint32(value)
		}
		return uint64(p.mask), true
	case 0x94c:
		if write {
			p.inService &^= uint32(value)
		}
		return uint64(p.inService), true
	}
	return 0, false
}
