package sun386i

// The Intel 82380 divides its eight DMA channels into banks of four. A
// set/reset mask write names one channel in the low two bits and its new mask
// in bit 2. Mode I selects the same channel and supplies the transfer mode.
type dmaBank struct {
	chainRequest, chainEmpty, waiting      byte
	mask                                   byte
	mode                                   [4]byte
	modeII, busSize, chaining              [4]byte
	commandI, commandII, request, terminal byte
}

func (d *dmaBank) write(reg byte, v byte) bool {
	switch reg {
	case 0x08:
		d.commandI = v
	case 0x09:
		bit := byte(1) << (v & 3)
		if v&4 != 0 {
			d.request |= bit
		} else {
			d.request &^= bit
		}
	case 0x0e:
		d.mask = 0
	case 0x0f:
		d.mask = v & 15
	case 0x0a:
		bit := byte(1) << (v & 3)
		if v&4 != 0 {
			d.mask |= bit
		} else {
			d.mask &^= bit
		}
	case 0x0b:
		d.mode[v&3] = v
	case 0x18:
		d.busSize[v&3] = v
	case 0x19:
		line := v & 3
		bit := byte(1) << line
		if v&4 != 0 && d.chaining[line]&4 == 0 {
			d.chainRequest |= bit
			d.chainEmpty |= bit
		} else if v&4 == 0 {
			d.chainRequest &^= bit
			d.chainEmpty &^= bit
			d.waiting &^= bit
		}
		d.chaining[line] = v
	case 0x1b:
		d.modeII[v&3] = v
	case 0x1a:
		d.commandII = v
	default:
		return false
	}
	return true
}

// The 82380 shares a low/high byte pointer among its channel registers.
// The PC-compatible page registers access target bits 16..23 directly.
type channelDMA struct {
	target, requester, count uint32
}

func (m *Machine) dmaRegister(channels *[8]channelDMA, port byte) (line int, word *uint32, shift uint, toggle bool) {
	if port >= 0x90 && port <= 0x9f {
		line = int((port - 0x90) / 2)
		c := &channels[line]
		return line, &c.requester, uint(port&1)*16 + m.dmaByte, true
	}
	for i, page := range [...]byte{0x87, 0x83, 0x81, 0x82, 0x8f, 0x8b, 0x89, 0x8a} {
		if port == page {
			return i, &channels[i].target, 16, false
		}
	}
	base := 0
	if port >= 0xc0 {
		base, port = 4, port-0xc0
	}
	if port&^0x17 != 0 {
		return 0, nil, 0, false
	}
	line = base + int(port&7)/2
	c := &channels[line]
	if port&1 != 0 {
		if port&0x10 != 0 {
			return line, &c.count, 16, false
		}
		return line, &c.count, m.dmaByte, true
	}
	if port&0x10 != 0 {
		return line, &c.target, 24, false
	}
	return line, &c.target, m.dmaByte, true
}

func (m *Machine) dmaAccess(port byte, v *byte, write bool) bool {
	if write && port == 0x0c {
		m.dmaByte = 0
		return true
	}
	line, word, shift, toggle := m.dmaRegister(&m.dmaChannels, port)
	if word == nil {
		return false
	}
	if write {
		_, base, _, _ := m.dmaRegister(&m.dmaBase, port)
		bank := &m.dma[line/4]
		bit := byte(1) << (line % 4)
		*base = *base&^(uint32(255)<<shift) | uint32(*v)<<shift
		if bank.chaining[line%4]&4 == 0 {
			*word = *base
		} else if base == &m.dmaBase[line].target && shift == 24 {
			bank.chainRequest &^= bit
			bank.chainEmpty &^= bit
			if bank.waiting&bit != 0 {
				m.reloadDMA(line)
			}
		}
	} else {
		*v = byte(*word >> shift)
	}
	if toggle {
		m.dmaByte ^= 8
	}
	return true
}

func (m *Machine) reloadDMA(line int) {
	bank := &m.dma[line/4]
	bit := byte(1) << (line % 4)
	m.dmaChannels[line] = m.dmaBase[line]
	bank.waiting &^= bit
	bank.chainEmpty |= bit
	bank.chainRequest |= bit
}
