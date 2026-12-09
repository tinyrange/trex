package scsi

import (
	"bytes"
	"encoding/binary"
)

const cdMaxReadSpeed = 4234 // Nominal 24× CD speed in kB/s.

// modeSense reports current, default or changeable optical parameters.
func (d *Optical) modeSense(cdb []byte) Result {
	ten := cdb[0] == 0x5a
	allowed := byte(8) // disable block descriptors
	if ten {
		allowed |= 0x10
	} // LLBAA: no block descriptors are returned
	if cdb[1] & ^allowed != 0 || (cdb[3] != 0 && cdb[3] != 0xff) {
		return d.check(5, 0x24, 0)
	}
	pc, page := cdb[2]>>6, cdb[2]&63
	if pc == 3 {
		return d.check(5, 0x39, 0)
	} // saving parameters not supported
	if page != 1 && page != 0x2a && page != 0x3f {
		return d.check(5, 0x24, 0)
	}
	header, n := 4, uint32(cdb[4])
	if ten {
		header, n = 8, uint32(binary.BigEndian.Uint16(cdb[7:9]))
	}
	b := make([]byte, header)
	if ten {
		b[3] = 0x80
	} else {
		b[2] = 0x80
	} // immutable medium
	if d.sectorSize != 0 && cdb[1]&8 == 0 && (!ten || cdb[1]&0x10 == 0) {
		desc := make([]byte, 8)
		size := d.sectorSize
		if pc == 1 {
			size = 0xffffff
		} else if pc == 2 {
			size = 2048
		}
		binary.BigEndian.PutUint32(desc[4:], size)
		if ten {
			b[7] = 8
		} else {
			b[3] = 8
		}
		b = append(b, desc...)
	}
	if page == 1 || page == 0x3f {
		// RS540 sets the high recovery parameter bit during drive initialization.
		// The medium is immutable and the drive advertises zero retry counts.
		r := make([]byte, 12)
		r[0], r[1] = 1, 10
		switch pc {
		case 0:
			r[2] = d.recoveryParameter
		case 1:
			r[2] = 0x80
		}
		b = append(b, r...)
	}
	if page == 0x2a || page == 0x3f {
		// MMC CD/DVD capabilities and mechanical status, no audio/writing.
		p := make([]byte, 22)
		p[0], p[1] = 0x2a, 20
		if pc != 1 {
			if d.sectorSize == 0 {
				p[2] = 8 // DVD-ROM read
			} else {
				speed := uint16(cdMaxReadSpeed)
				if pc == 0 && d.readSpeed != 0 {
					speed = d.readSpeed
				}
				binary.BigEndian.PutUint16(p[8:], cdMaxReadSpeed)
				binary.BigEndian.PutUint16(p[14:], speed)
			}
			p[6] = 0x29 // tray, eject and locking supported
			if d.prevent {
				p[6] |= 2
			}
		}
		b = append(b, p...)
	}
	if ten {
		binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	} else {
		b[0] = byte(len(b) - 1)
	}
	return Result{Data: allocation(b, n)}
}

// Validate every page before committing the change to the recovery policy.
func (d *Optical) selectMode(cdb, data []byte) Result {
	ten := cdb[0] == 0x55
	header, n := 4, int(cdb[4])
	if ten {
		header, n = 8, int(binary.BigEndian.Uint16(cdb[7:]))
	}
	if cdb[1]&^byte(0x11) != 0 || (d.sectorSize == 0 && cdb[1]&0x10 == 0) {
		return d.check(5, 0x24, 0)
	}
	if cdb[1]&1 != 0 {
		return d.check(5, 0x39, 0)
	}
	if len(data) != n {
		return d.check(5, 0x1a, 0)
	}
	if n == 0 {
		return Result{}
	}
	if n < header {
		return d.check(5, 0x1a, 0)
	}
	desc := int(data[3])
	if ten {
		desc = int(binary.BigEndian.Uint16(data[6:8]))
	}
	if desc != 0 && (desc != 8 || d.sectorSize == 0) || header+desc > len(data) {
		return d.check(5, 0x26, 0)
	}
	size := d.sectorSize
	if desc == 8 {
		size = binary.BigEndian.Uint32(data[header+4:]) & 0xffffff
		if size == 0 {
			size = d.sectorSize
		}
		if size != 512 && size != 1024 && size != 2048 {
			return d.check(5, 0x26, 0)
		}
	}
	recovery := d.recoveryParameter
	for data = data[header+desc:]; len(data) > 0; {
		if len(data) < 2 || len(data) < 2+int(data[1]) {
			return d.check(5, 0x1a, 0)
		}
		page := data[:2+int(data[1])]
		data = data[len(page):]
		if page[0] != 1 && page[0] != 0x2a {
			return d.check(5, 0x26, 0)
		}
		current := d.modeSense([]byte{0x1a, 8, page[0], 0, 255, 0})
		expected := current.Data[4:]
		if page[0] == 1 && len(page) == len(expected) {
			recovery = page[2] & 0x80
			expected[2] = recovery
		}
		if !bytes.Equal(page, expected) {
			return d.check(5, 0x26, 0)
		}
	}
	d.recoveryParameter = recovery
	d.sectorSize = size
	return Result{}
}
