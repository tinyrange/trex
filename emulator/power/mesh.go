package power

// mesh is Paddington's MESH SCSI cell with the iMac's unpopulated target bus.
// The initiator still has live bus signals, a command FIFO and interrupts.
type mesh struct {
	register    [16]byte
	fifo        [16]byte
	count       byte
	selectionAt uint64
}

func newMESH() mesh {
	return mesh{register: [16]byte{10: 1, 11: 7, 14: 0xe2}}
}

func (m *mesh) advance(now uint64) {
	if m.selectionAt != 0 && now >= m.selectionAt {
		m.selectionAt = 0
		m.register[5] &^= 0x60
		m.register[7] |= 1 // Selection timeout.
		m.register[10] |= 2
	}
}

func (m *mesh) interrupt() bool { return m.register[9]&m.register[10] != 0 }

func (m *mesh) access(reg int, write bool, data byte, now uint64) byte {
	m.advance(now)
	if !write {
		switch reg {
		case 2:
			if m.count == 0 || m.register[3]&0x80 != 0 {
				return 0
			}
			value := m.fifo[0]
			copy(m.fifo[:], m.fifo[1:m.count])
			m.count--
			return value
		case 6:
			return m.count
		default:
			return m.register[reg]
		}
	}
	switch reg {
	case 2:
		if m.count < byte(len(m.fifo)) && m.register[3]&0x80 == 0 {
			m.fifo[m.count] = data
			m.count++
		}
	case 3:
		m.sequence(data, now)
	case 4:
		m.register[reg] = data & 0x3f
	case 5:
		m.register[reg] = data & 0xe0
		if data&0x80 != 0 {
			m.selectionAt = 0
			m.register[8] |= 0x20
			m.register[10] |= 4
		}
	case 7, 8:
		m.register[reg] &^= data
		if m.register[reg] == 0 {
			m.register[10] &^= 1 << (reg - 6)
		}
	case 9:
		m.register[reg] = data & 7
	case 10:
		m.register[reg] &^= data & 7
		if data&2 != 0 {
			m.register[7] = 0
		}
		if data&4 != 0 {
			m.register[8] = 0
		}
	case 11, 12:
		m.register[reg] = data & 7
	case 0, 1, 13, 15:
		m.register[reg] = data
	}
	return 0
}

func (m *mesh) sequence(value byte, now uint64) {
	m.register[3] = value
	m.register[10] &^= 1
	switch value & 15 {
	case 1: // Arbitration, with no competing initiators.
		m.register[5] |= 0x40
	case 2: // Selection, with no target to assert BSY.
		m.register[5] = m.register[5]&^0x40 | 0x20
		timeout := uint64(m.register[15])
		if timeout == 0 {
			timeout = 25
		}
		m.selectionAt = now + timeout*10000
		return
	case 3, 4, 5, 6, 7, 8: // A data or control phase without an active target.
		m.register[7] |= 2
		m.register[10] |= 2
		return
	case 9, 0xe: // Bus free or controller reset.
		m.register[4], m.register[5] = 0, 0
		m.selectionAt = 0
		if value&15 == 0xe {
			m.count = 0
			for i := 7; i <= 10; i++ {
				m.register[i] = 0
			}
		}
	case 0xf:
		m.count = 0
	}
	m.register[10] |= 1
}
