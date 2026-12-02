package power

import (
	"github.com/tinyrange/trex/scsi"
)

// NCR 53C810 byte-addressed register file behind the PCI I/O and memory BARs.
type prepSCSI struct {
	target, lun, carry, status byte
	need, wake                 uint32
	waiting                    bool
	data, cdb, msg             []byte
	reg                        [128]byte
	disk                       *scsi.Disk
	cd                         *scsi.Optical
}

func (s *prepSCSI) access(m *Machine, off int, size int, write bool, value uint64) uint64 {
	var result uint64
	for i := 0; i < size; i++ {
		r := off + i
		b := s.reg[r]
		if write {
			b = byte(value >> uint(8*(size-i-1)))
			switch r {
			case 0x14: // ISTAT: software reset, abort, signal process
				if b&0x40 != 0 {
					s.reg = [128]byte{}
				}
				if b&0x80 != 0 {
					s.reg[0xc] |= 0x10
				}
				s.reg[r] = b & 0x60
				if b&0x20 != 0 && s.waiting {
					s.put(0x2c, s.wake)
					s.execute(m)
				}
			case 0xc, 0xe, 0xf, 0x42, 0x43: // status
			default:
				s.reg[r] = b
			}
			if r == 0x2f && s.reg[0x38]&1 == 0 || r == 0x3b && b&4 != 0 {
				s.execute(m)
			}
		} else {
			switch r {
			case 0xc: // DMA FIFO empty; pending interrupts clear on read
				b |= 0x80
				s.reg[r] = 0
			case 0x14:
				if s.reg[0xc] != 0 {
					b |= 1
				}
				if s.reg[0x42]|s.reg[0x43] != 0 {
					b |= 2
				}
			case 0x1a: // CTEST2 latches and acknowledges SIGP
				if s.reg[0x14]&0x20 != 0 {
					b |= 0x40
					s.reg[0x14] &^= 0x20
				}
			case 0x42, 0x43:
				s.reg[r] = 0
			}
		}
		result = result<<8 | uint64(b)
	}
	m.prep.updateIRQ(m)
	return result
}
