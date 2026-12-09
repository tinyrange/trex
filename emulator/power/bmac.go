package power

import "encoding/binary"

// bmac exposes the Mac I/O Ethernet controller and its serial PHY
// management pins. The board starts with the Ethernet link disconnected.
type bmac struct {
	registers [128]uint32
	phy       [32]uint16
	in, out   uint32
	inBits    int
	outBits   int
	data      bool
}

func (b *bmac) access(offset uint64, size int, write bool, value uint64) (uint64, bool) {
	lane := int(offset & 15)
	if lane+size > 4 {
		return 0, false
	}
	index := offset >> 4
	var word [4]byte
	binary.LittleEndian.PutUint32(word[:], b.registers[index])
	if write {
		for i := range size {
			word[lane+i] = byte(value >> uint(8*(size-1-i)))
		}
		updated := binary.LittleEndian.Uint32(word[:])
		switch offset &^ 15 {
		case 0x160, 0x170, 0x200:
			// XCVRIF link status is supplied by the PHY. CHIPID and
			// the interrupt status register are read-only.
			if offset&^15 == 0x160 {
				b.registers[index] = updated &^ 0x100
			}
		case 0x180:
			b.management(updated)
			b.registers[index] = updated & 7
		case 0x420, 0x620:
			b.registers[index] = 0 // Reset completes with no queued frames.
		default:
			b.registers[index] = updated
		}
	}
	if offset&^15 == 0x180 {
		binary.LittleEndian.PutUint32(word[:], b.registers[index])
		if b.data {
			word[0] |= 8
		}
	}
	if offset&^15 == 0x200 && !write {
		b.registers[index] = 0
	}
	return loadBE(word[lane:], size), true
}

func (b *bmac) management(value uint32) {
	old := b.registers[0x18]
	if value&1 == 0 || old&1 != 0 {
		return
	}
	if value&4 == 0 {
		if b.outBits != 0 {
			b.outBits--
			b.data = b.out&(1<<b.outBits) != 0
		} else {
			b.data = true // Open-drain data pin is pulled high.
		}
		return
	}
	bit := value >> 1 & 1
	if b.inBits == 0 && bit != 0 {
		return // Preamble and idle ones precede the start bit.
	}
	b.in = b.in<<1 | bit
	b.inBits++
	if b.inBits == 14 && b.in>>10 == 6 {
		address, register := b.in>>5&31, b.in&31
		b.out = 0x3ffff
		if address == 0 {
			b.out = 0x20000 | uint32(b.phy[register])
		}
		b.in, b.inBits, b.outBits, b.data = 0, 0, 18, true
	} else if b.inBits == 32 {
		address, reg := b.in>>23&31, b.in>>18&31
		if b.in>>28 == 5 && address == 0 && (reg == 0 || reg == 4) {
			b.phy[reg] = uint16(b.in)
			if reg == 0 {
				b.phy[0] &^= 0x8200 // Reset and autonegotiation restart are strobes.
			}
		}
		b.in, b.inBits = 0, 0
	}
}
