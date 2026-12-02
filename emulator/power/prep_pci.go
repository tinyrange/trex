package power

import "encoding/binary"

type prepPCI struct {
	config [256]byte
	scsi   bool
}

func newPRePPCI(scsi bool) prepPCI {
	p := prepPCI{scsi: scsi}
	if scsi {
		binary.LittleEndian.PutUint32(p.config[:], 0x00011000)
		p.config[4], p.config[8], p.config[11] = 7, 1, 1
		binary.LittleEndian.PutUint32(p.config[16:], 0x1001)
		binary.LittleEndian.PutUint32(p.config[20:], 0x01000000)
		p.config[60], p.config[61] = 13, 1
	} else {
		binary.LittleEndian.PutUint32(p.config[:], 0x04848086)
		p.config[4], p.config[10], p.config[11] = 7, 1, 6
	}
	return p
}

func (p *prepPCI) access(offset int, size int, write bool, value uint64) uint64 {
	for i := 0; i < size && write; i++ {
		reg := offset + i
		b := byte(value >> uint(8*(size-1-i)))
		switch {
		case reg == 4:
			p.config[reg] = b & 7
		case p.scsi && reg >= 16 && reg < 24:
			if reg == 16 {
				b = 1
			}
			if reg == 20 {
				b = 0
			}
			p.config[reg] = b
		case reg == 0xc || reg == 0xd || reg == 0x3c:
			p.config[reg] = b
		}
	}
	return loadBE(p.config[offset:], size)
}
