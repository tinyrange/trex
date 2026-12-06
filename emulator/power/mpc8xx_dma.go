package power

import "encoding/binary"

const (
	idmaValid      = 0x8000
	idmaWrap       = 0x2000
	idmaInterrupt  = 0x1000
	idmaLast       = 0x0800
	idmaContinuous = 0x0200
	idmaAuxDone    = 4
	idmaDone       = 2
	idmaNoBuffer   = 1
	idmaCPICError  = 1 << 22
)

// MPC860 User's Manual, chapters 18 and 19. Parameter RAM and the two
// independent DMA channels share the internal memory map.
type mpc8xxDMA struct {
	ram           [0x2000]byte
	status, mask  [2]byte
	configuration uint16
	command       uint16
	riscTraps     [4]uint16
}

func (d *mpc8xxDMA) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	if offset >= 0x2000 && offset < 0x4000 && uint64(size) <= 0x4000-offset && (size == 1 || size == 2 || size == 4) {
		return accessBigEndianMemory(d.ram[offset-0x2000:offset-0x2000+uint64(size)], write, value), true
	}
	if offset == 0x9c0 && size == 2 {
		if write && value&1 != 0 && !d.executeCommand(uint16(value)) {
			return 0, false
		}
		return uint64(d.command), true
	}
	if offset == 0x9c4 && size == 2 {
		if write {
			d.configuration = uint16(value)
		}
		return uint64(d.configuration), true
	}
	if offset >= 0x9cc && offset <= 0x9d2 && offset&1 == 0 && size == 2 {
		trap := &d.riscTraps[(offset-0x9cc)/2]
		if write {
			*trap = uint16(value)
		}
		return uint64(*trap), true
	}
	if offset < 0x910 || offset > 0x91c || size != 1 || offset&3 != 0 {
		return 0, false
	}
	channel := (offset - 0x910) / 8
	if offset&4 != 0 {
		if write {
			d.mask[channel] = byte(value) & 7
		}
		return uint64(d.mask[channel]), true
	}
	if write {
		d.status[channel] &^= byte(value) & 7
	}
	return uint64(d.status[channel]), true
}

func (d *mpc8xxDMA) executeCommand(command uint16) bool {
	channel := (command >> 4) & 15
	opcode := (command >> 8) & 15
	if opcode != 5 || (channel != 1 && channel != 5) {
		return false
	}
	// INIT IDMA resets the channel's descriptor cursor to its configured
	// base. Descriptors supplied later control actual data transfers.
	parameter := d.parameterRAM(int(channel >> 2))
	binary.BigEndian.PutUint16(parameter[0xc:], binary.BigEndian.Uint16(parameter))
	d.command = command &^ 1
	return true
}

func (d *mpc8xxDMA) parameterRAM(channel int) []byte {
	base := 0x1cc0 + channel*0x100
	return d.ram[base : base+0x3c]
}

func (d *mpc8xxDMA) interruptSources() uint32 {
	var sources uint32
	for channel, status := range d.status {
		if status&d.mask[channel] != 0 {
			sources |= 1 << (21 - channel)
		}
	}
	return sources
}

// transfer runs a contiguous chain of memory-to-memory IDMA descriptors.
// The descriptor and SDRAM addresses are physical, independent of the CPU TLB.
func (d *mpc8xxDMA) transfer(m *Machine, channel int) uint32 {
	be := binary.BigEndian
	parameter := d.parameterRAM(channel)
	if be.Uint16(parameter[2:])&7 != 0 { // DCMR requires memory and dual-address cycles
		return idmaCPICError
	}
	cursor := parameter[0xc:0xe]
	for range len(d.ram) / 16 {
		offset := int(be.Uint16(cursor)) - 0x2000
		if offset < 0 || offset > len(d.ram)-16 || offset%16 != 0 {
			return idmaCPICError
		}
		bd := d.ram[offset : offset+16]
		control := be.Uint16(bd)
		if control&idmaValid == 0 {
			d.status[channel] |= idmaNoBuffer
			return 0
		}
		count := uint64(be.Uint32(bd[4:]))
		source, destination := uint64(be.Uint32(bd[8:])), uint64(be.Uint32(bd[12:]))
		if source+count > uint64(len(m.Mem)) || destination+count > uint64(len(m.Mem)) {
			be.PutUint16(bd, control&^idmaValid)
			return idmaCPICError
		}
		if count != 0 {
			_ = m.WriteReal(destination, m.Mem[source:source+count])
		}
		if control&idmaContinuous == 0 {
			be.PutUint16(bd, control&^idmaValid)
		}
		next := uint16(offset + 0x2000 + 16)
		if control&idmaWrap != 0 {
			next = be.Uint16(parameter)
		}
		be.PutUint16(cursor, next)
		if control&idmaInterrupt != 0 {
			d.status[channel] |= idmaAuxDone
		}
		if control&idmaLast != 0 {
			d.status[channel] |= idmaDone
			return 0
		}
	}
	d.status[channel] |= idmaNoBuffer
	return 0
}

func accessBigEndianMemory(memory []byte, write bool, value uint64) uint64 {
	if write {
		for i := len(memory) - 1; i >= 0; i-- {
			memory[i] = byte(value)
			value >>= 8
		}
		return 0
	}
	for _, b := range memory {
		value = value<<8 | uint64(b)
	}
	return value
}
