package pcnet

// The Fast Ethernet model exposes a copper MII PHY at address zero. It
// advertises the 10/100 modes supported by the virtual Ethernet link.
type miiPHY struct {
	control, advertisement uint16
}

func (p *miiPHY) reset() {
	p.control, p.advertisement = 0x3100, 0x01e1
}

func (p *miiPHY) link(connected bool) bool { return connected && p.control&0x0c00 == 0 }

func (p *miiPHY) read(reg uint16, connected bool) uint16 {
	if reg>>5 != 0 {
		return 0xffff
	}
	link := p.link(connected)
	switch reg {
	case 0:
		return p.control
	case 1:
		status := uint16(0x7809) // 10/100, half/full duplex, autonegotiation
		if link {
			status |= 4
			if p.control&0x1000 != 0 {
				status |= 0x20
			}
		}
		return status
	case 4:
		return p.advertisement
	case 5:
		if link && p.control&0x1000 != 0 {
			return 0x41e1
		}
	case 6:
		if link && p.control&0x1000 != 0 {
			return 1
		}
	}
	return 0
}

func (p *miiPHY) write(reg, data uint16) {
	switch reg {
	case 0:
		if data&0x8000 != 0 {
			p.reset()
			return
		}
		p.control = data & 0x7d00
	case 4:
		p.advertisement = data & 0x2dff
	}
}
