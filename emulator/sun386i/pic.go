package sun386i

import "math/bits"

// M82380 section 4. Each bank has its own initialization, mask and
// in-service state. The acknowledge vector is programmed per input.
type interruptBank struct {
	vector                        [8]byte
	mask, request, service, level byte
	icw1, icw2, init              byte
	readService, autoEOI          bool
}

func (m *Machine) interruptPort(addr uint64) (*interruptBank, byte) {
	if addr < 0xb0000000 || addr > 0xb00000ff {
		return nil, 0
	}
	bank := 0
	switch byte(addr) & 0xf0 {
	case 0x30:
	case 0x20:
		bank = 1
	case 0xa0:
		bank = 2
	default:
		return nil, 0
	}
	reg := byte(addr) & 15
	if reg > 2 && reg < 8 || bank == 0 && (reg == 13 || reg == 14) || bank == 1 && reg == 10 {
		return nil, 0
	}
	return &m.interrupts[bank], reg
}

func (p *interruptBank) read(reg byte) byte {
	switch reg {
	case 0:
		if p.readService {
			return p.service
		}
		return p.request
	case 1:
		return p.mask
	case 2:
		return p.icw2
	default:
		return p.vector[reg-8]
	}
}

func (p *interruptBank) write(reg, v byte) {
	switch reg {
	case 0:
		switch {
		case v&0x10 != 0:
			p.icw1, p.init, p.mask, p.request, p.service = v, 2, 0, 0, 0
			p.readService, p.autoEOI = false, false
		case v&8 != 0:
			if v&2 != 0 {
				p.readService = v&1 != 0
			}
		case v&0x20 != 0:
			line := bits.TrailingZeros8(p.service)
			if v&0x40 != 0 {
				line = int(v & 7)
			}
			p.service &^= 1 << line
		}
	case 1:
		switch p.init {
		case 2:
			p.icw2 = v
			if p.icw1&2 == 0 {
				p.init = 3
				return
			}
		case 3:
		case 4:
			p.autoEOI = v&2 != 0
			p.init = 0
			return
		default:
			p.mask = v
			return
		}
		p.init = 0
		if p.icw1&1 != 0 {
			p.init = 4
		}
	case 2: // read-only ICW2
	default:
		p.vector[reg-8] = v
	}
}

// The 82380 cascades C into B input 2 and B into A input 2. Bank A
// shares that input with the higher-priority internal ICW2 notification.
func (p *interruptBank) pending(extra byte) int {
	line := bits.TrailingZeros8((p.request | extra) &^ p.mask)
	if line >= bits.TrailingZeros8(p.service) {
		return 8
	}
	return line
}

func (p *interruptBank) signal(line byte, active bool) {
	bit := byte(1) << line
	if active && (p.level&bit == 0 || p.icw1&8 != 0) {
		p.request |= bit
	}
	if active {
		p.level |= bit
	} else {
		p.level &^= bit
		if p.icw1&8 != 0 {
			p.request &^= bit
		}
	}
}

func (p *interruptBank) accept(line int) {
	bit := byte(1) << line
	p.request &^= bit
	if p.icw1&8 != 0 {
		p.request |= p.level & bit
	}
	if !p.autoEOI {
		p.service |= bit
	}
}

func (m *Machine) cascade(bank int) byte {
	if bank < 2 && m.interrupts[bank+1].pending(m.cascade(bank+1)) < 8 {
		return 4
	}
	return 0
}

func (m *Machine) acknowledge() (byte, bool) {
	for i := range m.interrupts {
		p := &m.interrupts[i]
		line := p.pending(m.cascade(i))
		if line == 8 {
			return 0, false
		}
		local := p.request&(1<<line) != 0
		p.accept(line)
		if i == 2 || line != 2 || local {
			return p.vector[line], true
		}
	}
	return 0, false
}

func (m *Machine) deviceInterrupts() {
	// The internal chaining request remains asserted until the base
	// registers are supplied or its channel leaves chaining mode.
	if m.dma[0].chainRequest|m.dma[1].chainRequest != 0 {
		m.interrupts[0].request |= 2
	} else {
		m.interrupts[0].request &^= 2
	}
	m.interrupts[2].signal(0, m.scsi.IRQ)
	m.interrupts[1].signal(6, m.floppy.IRQ)
	m.interrupts[1].signal(1, m.serial.Interrupt())
}
