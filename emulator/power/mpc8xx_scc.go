package power

import "encoding/binary"

// MPC860 User's Manual, SCC general registers and HDLC parameter RAM.
// The register block permits configuration with the physical line disconnected.
type mpc8xxSCC struct {
	modeLow, modeHigh     uint32
	protocol, sync        uint16
	events, interruptMask uint16
}

func (s *mpc8xxSCC) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	switch {
	case offset == 0 && size == 4:
		if write {
			s.modeLow = uint32(value)
		}
		return uint64(s.modeLow), true
	case offset == 4 && size == 4:
		if write {
			s.modeHigh = uint32(value)
		}
		return uint64(s.modeHigh), true
	case offset == 0x08 && size == 2:
		if write {
			s.protocol = uint16(value)
		}
		return uint64(s.protocol), true
	case offset == 0x0c && size == 2:
		return 0, true // Transmit on demand self-clears; no line clock is present.
	case offset == 0x0e && size == 2:
		if write {
			s.sync = uint16(value)
		}
		return uint64(s.sync), true
	case offset == 0x10 && size == 2:
		if write {
			s.events &^= uint16(value)
		}
		return uint64(s.events), true
	case offset == 0x14 && size == 2:
		if write {
			s.interruptMask = uint16(value)
		}
		return uint64(s.interruptMask), true
	case offset == 0x17 && size == 1:
		return 0, true // Disconnected cable supplies no live carrier or clock.
	}
	return 0, false
}

func (b *cisco2600Board) sccCommand(command uint16) bool {
	// The SCC channels are 0, 4, 8 and 12 in the CP command register.
	if command&0xf03f != 1 {
		return false
	}
	index := int(command >> 6 & 3)
	opcode := command >> 8 & 15
	params := b.dma.ram[0x1c00+0x100*index:]
	be := binary.BigEndian
	switch opcode {
	case 0, 1, 2: // Initialize both parameters, RX only, or TX only.
		if opcode != 2 {
			be.PutUint16(params[0x10:], be.Uint16(params))
		}
		if opcode != 1 {
			be.PutUint16(params[0x20:], be.Uint16(params[2:]))
		}
		return true
	case 3, 4, 5, 6: // Hunt, stop TX, graceful stop, restart TX.
		return true // The SCC has no line traffic while disconnected.
	}
	return false
}
