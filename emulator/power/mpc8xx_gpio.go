package power

// Port A controls SCC and serial-interface pin assignments. Unconnected
// input pins read low, while outputs reflect the data latch.
type mpc8xxPortA struct {
	registers [4]uint16
}

func (p *mpc8xxPortA) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if size != 2 || offset < 0x950 || offset > 0x956 || offset&1 != 0 {
		return 0, false
	}
	index := (offset - 0x950) / 2
	if write {
		p.registers[index] = uint16(value)
	}
	result := p.registers[index]
	if index == 3 {
		result &= p.registers[0]
	}
	return uint64(result), true
}

// Port B handoff registers described by the MPC860 User's Manual, section 33.3.2.
type mpc8xxPortB struct {
	direction, assignment, openDrain, data uint32
}

func (p *mpc8xxPortB) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	var register *uint32
	switch offset {
	case 0xab8:
		register = &p.direction
	case 0xabc:
		register = &p.assignment
	case 0xac0, 0xac2:
		register = &p.openDrain
	case 0xac4:
		register = &p.data
	default:
		return 0, false
	}
	if offset == 0xac2 && size == 2 {
		if write {
			p.openDrain = uint32(value) & 0xffff
		}
		return uint64(p.openDrain), true
	}
	if offset == 0xac2 || size != 4 {
		return 0, false
	}
	if write {
		*register = uint32(value)
	}
	return uint64(*register), true
}

const mpc8xxPCSO = 0x964

// Port C exposes five 16-bit registers. Output bits are driven from the data
// latch, while the board handles the wiring of the DREQ pins.
type mpc8xxPortC struct {
	registers [5]uint16
}

func (p *mpc8xxPortC) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if size != 2 || offset < 0x960 || offset > 0x968 || offset&1 != 0 {
		return 0, false
	}
	index := (offset - 0x960) / 2
	if write {
		p.registers[index] = uint16(value)
	}
	read := p.registers[index]
	if offset == 0x966 {
		read &= p.registers[0] &^ p.registers[1]
	}
	return uint64(read), true
}
