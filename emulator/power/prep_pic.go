package power

import "math/bits"

// Cascaded 8259A interrupt controllers. PCI INT A of the onboard 53C810
// is routed to IRQ13, a level-sensitive input on the second controller.
type prepPIC struct {
	mask, levelMask, inputs, irr, isr byte
	base, init, icw1, lowest          byte
	readISR, autoEOI                  bool
}

func (p *prepPIC) set(line byte, high bool) {
	bit := byte(1) << line
	if high {
		if p.inputs&bit == 0 || p.levelMask&bit != 0 {
			p.irr |= bit
		}
		p.inputs |= bit
	} else {
		p.inputs &^= bit
		if p.levelMask&bit != 0 {
			p.irr &^= bit
		}
	}
}

func (p *prepPIC) first(lines byte) byte {
	start := (p.lowest + 1) & 7
	rank := byte(bits.TrailingZeros8(bits.RotateLeft8(lines, -int(start))))
	if rank == 8 {
		return 8
	}
	return (start + rank) & 7
}

func (p *prepPIC) pending() byte {
	candidate := p.first(p.irr &^ p.mask)
	if candidate == 8 {
		return 8
	}
	active := p.first(p.isr)
	if active != 8 && ((candidate-p.lowest-1)&7) >= ((active-p.lowest-1)&7) {
		return 8
	}
	return candidate
}

func (p *prepPIC) acknowledge(line byte) {
	mask := byte(1) << line
	p.irr &^= mask
	if !p.autoEOI {
		p.isr |= mask
	}
	p.irr |= p.inputs & p.levelMask & mask
}

func (p *prepPIC) access(data, write bool, value byte) byte {
	if !write {
		if data {
			return p.mask
		}
		if p.readISR {
			return p.isr
		}
		return p.irr
	}
	if data {
		switch p.init {
		case 2:
			p.base = value & 0xf8
			if p.icw1&2 == 0 {
				p.init = 3
			} else if p.icw1&1 != 0 {
				p.init = 4
			} else {
				p.init = 0
			}
		case 3:
			if p.icw1&1 != 0 {
				p.init = 4
			} else {
				p.init = 0
			}
		case 4:
			p.autoEOI = value&2 != 0
			p.init = 0
		default:
			p.mask = value
		}
	} else if value&0x10 != 0 {
		*p = prepPIC{init: 2, icw1: value, lowest: 7, inputs: p.inputs, levelMask: p.levelMask}
	} else if value&8 != 0 {
		if value&2 != 0 {
			p.readISR = value&1 != 0
		}
	} else {
		line := value & 7
		if value&0x40 == 0 {
			line = p.first(p.isr)
		}
		if value&0x20 != 0 && line < 8 {
			p.isr &^= 1 << line
		}
		if value&0x80 != 0 && line < 8 {
			p.lowest = line
		}
	}
	return value
}

func (n *prepBoard) updateIRQ(m *Machine) {
	s := &n.scsi
	irq := s.reg[0xc]&s.reg[0x39] != 0 || s.reg[0x42]&s.reg[0x40] != 0 || s.reg[0x43]&s.reg[0x41] != 0
	n.pic[0].set(4, n.serial.IRQ)
	n.pic[1].set(5, irq)
	n.pic[1].set(7, n.net != nil && n.net.chip.Interrupt()) // PCI slot INTA, IRQ15
	n.pic[0].set(2, n.pic[1].pending() < 8)
	m.CPUs[0].SetExternalInterrupt(n.pic[0].pending() < 8)
}

func (n *prepBoard) iack(m *Machine) byte {
	line := n.pic[0].pending()
	if line >= 8 {
		return n.pic[0].base + 7
	}
	n.pic[0].acknowledge(line)
	vector := n.pic[0].base + line
	if line == 2 {
		line = n.pic[1].pending()
		if line < 8 {
			n.pic[1].acknowledge(line)
		} else {
			line = 7
		}
		vector = n.pic[1].base + line
		n.pic[0].set(2, false)
	}
	n.updateIRQ(m)
	return vector
}
