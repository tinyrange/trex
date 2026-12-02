package power

// ISA DMA programming registers. The high controller's channel zero
// cascades the low controller. Neither PCI bus-master DMA nor the NCR
// SCRIPTS processor uses an ISA transfer channel.
type prepDMA struct {
	base, current                    [8]uint16 // alternating address and terminal count
	mode                             [4]byte
	mask, request, terminal, command byte
	high                             bool
}

func (d *prepDMA) access(reg byte, write bool, value byte) byte {
	if reg < 8 {
		shift := uint(0)
		if d.high {
			shift = 8
		}
		d.high = !d.high
		if write {
			d.base[reg] = d.base[reg]&^(0xff<<shift) | uint16(value)<<shift
			d.current[reg] = d.base[reg]
		}
		return byte(d.current[reg] >> shift)
	}
	if !write {
		switch reg {
		case 8:
			v := d.request<<4 | d.terminal
			d.terminal = 0
			return v
		case 15:
			return d.mask | 0xf0
		}
		return 0xff
	}
	bit := byte(1) << (value & 3)
	switch reg {
	case 8:
		d.command = value
	case 9:
		d.request &^= bit
		if value&4 != 0 {
			d.request |= bit
		}
	case 10:
		d.mask &^= bit
		if value&4 != 0 {
			d.mask |= bit
		}
	case 11:
		d.mode[value&3] = value
	case 12:
		d.high = false
	case 13:
		d.high, d.command, d.request, d.terminal, d.mask = false, 0, 0, 0, 15
	case 14:
		d.mask = 0
	case 15:
		d.mask = value & 15
	}
	return value
}
