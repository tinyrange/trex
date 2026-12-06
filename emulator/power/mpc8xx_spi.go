package power

import "encoding/binary"

// MPC860 User's Manual, Serial Peripheral Interface. The CPM owns the
// descriptor cursors and exchanges data through the shared dual-port RAM.
const (
	mpc8xxSPIParameters = 0x1d80
	mpc8xxSPIInterrupt  = 1 << 5
	spiTransmitError    = 0x10
	spiReceiveBusy      = 0x04
	spiTransmitDone     = 0x02
	spiReceiveDone      = 0x01
)

type mpc8xxSPI struct {
	mode        uint16
	event, mask byte
}

func (s *mpc8xxSPI) access(offset uint64, size int, write bool, value uint64, transfer func()) (uint64, bool) {
	switch {
	case offset == 0xaa0 && size == 2:
		if write {
			s.mode = uint16(value)
		}
		return uint64(s.mode), true
	case offset == 0xaa6 && size == 1:
		if write {
			s.event &^= byte(value)
		}
		return uint64(s.event), true
	case offset == 0xaaa && size == 1:
		if write {
			s.mask = byte(value) & 0x37
		}
		return uint64(s.mask), true
	case offset == 0xaad && size == 1:
		if write && value&0x80 != 0 && s.mode&0x0300 == 0x0300 {
			transfer()
		}
		return 0, true
	}
	return 0, false
}

func (s *mpc8xxSPI) command(ram []byte, command uint16) bool {
	if command != 0x0051 && command != 0x0151 && command != 0x0251 {
		return false
	}
	be := binary.BigEndian
	p := ram[mpc8xxSPIParameters:]
	if command != 0x0251 {
		be.PutUint16(p[0x10:], be.Uint16(p))
	}
	if command != 0x0151 {
		be.PutUint16(p[0x20:], be.Uint16(p[2:]))
	}
	return true
}

func spiDescriptor(ram []byte, cursor uint16) []byte {
	offset := int(cursor) - 0x2000
	if offset < 0 || offset > len(ram)-8 || offset&7 != 0 {
		return nil
	}
	return ram[offset : offset+8]
}

func spiAdvance(cursor, base []byte, status uint16) {
	be := binary.BigEndian
	next := be.Uint16(cursor) + 8
	if status&0x2000 != 0 {
		next = be.Uint16(base)
	}
	be.PutUint16(cursor, next)
}

func spiBuffer(m *Machine, ram []byte, internal, address, length uint64) []byte {
	if address+length <= uint64(len(m.Mem)) {
		return m.Mem[address : address+length]
	}
	start := internal + 0x2000
	if address >= start && address-start+length <= uint64(len(ram)) {
		offset := address - start
		return ram[offset : offset+length]
	}
	return nil
}

func (s *mpc8xxSPI) transfer(m *Machine, ram []byte, internal uint64, exchange func(byte) byte) {
	be := binary.BigEndian
	p := ram[mpc8xxSPIParameters:]
	rxPointer, txPointer := p[0x10:], p[0x20:]
	for range len(ram) / 8 {
		tx := spiDescriptor(ram, be.Uint16(txPointer))
		if tx == nil {
			s.event |= spiTransmitError
			return
		}
		status := be.Uint16(tx)
		if status&0x8000 == 0 {
			return
		}
		length, address := uint64(be.Uint16(tx[2:])), uint64(be.Uint32(tx[4:]))
		buffer := spiBuffer(m, ram, internal, address, length)
		if buffer == nil {
			s.event |= spiTransmitError
			be.PutUint16(tx, status&^0x8000)
			return
		}
		data := make([]byte, length)
		for i, value := range buffer {
			switch {
			case s.mode&0x4000 != 0:
				data[i] = value
			case exchange != nil:
				data[i] = exchange(value)
			default:
				data[i] = 0xff
			}
		}
		if status&0x0200 == 0 {
			be.PutUint16(tx, status&^0x8000)
		}
		spiAdvance(txPointer, p[2:], status)
		if status&0x1000 != 0 {
			s.event |= spiTransmitDone
		}
		for len(data) != 0 {
			rx := spiDescriptor(ram, be.Uint16(rxPointer))
			if rx == nil || be.Uint16(rx)&0x8000 == 0 {
				s.event |= spiReceiveBusy
				break
			}
			control := be.Uint16(rx)
			n := min(len(data), int(be.Uint16(p[6:])))
			destination := uint64(be.Uint32(rx[4:]))
			buffer := spiBuffer(m, ram, internal, destination, uint64(n))
			if n == 0 || buffer == nil {
				s.event |= spiReceiveBusy
				break
			}
			copy(buffer, data[:n])
			if destination < uint64(len(m.Mem)) {
				m.stored(nil, destination, n)
			}
			be.PutUint16(rx[2:], uint16(n))
			if control&0x0200 == 0 {
				be.PutUint16(rx, control&^0x8000)
			}
			spiAdvance(rxPointer, p, control)
			if control&0x1000 != 0 {
				s.event |= spiReceiveDone
			}
			data = data[n:]
		}
		if status&0x0800 != 0 {
			return
		}
	}
}
