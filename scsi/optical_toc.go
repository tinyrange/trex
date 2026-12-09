package scsi

import "encoding/binary"

// readTOC describes the assigned image's single complete data session. The
// lead-out is the actual end of the block device, never a fixed disc size.
func (d *Optical) readTOC(cdb []byte) Result {
	format := cdb[2] & 15
	// SFF-8020i puts the format in the high bits of the control byte.
	// MMC gives it a separate field, retaining the earlier encoding.
	legacyFormat := cdb[9] >> 6
	if format == 0 {
		format = legacyFormat
	}
	if cdb[1]&^byte(2) != 0 || cdb[2]&0xf0 != 0 || format > 2 || (legacyFormat != 0 && legacyFormat != format) {
		return d.check(5, 0x24, 0)
	}
	start := cdb[6]
	allocationLength := uint32(binary.BigEndian.Uint16(cdb[7:9]))
	leadOut := uint64(d.media.Geometry().Size / 2048)
	if format == 2 {
		if start > 1 {
			return d.check(5, 0x24, 0)
		}
		b, ok := rawTOC(leadOut)
		if !ok {
			return d.check(5, 0x24, 0)
		}
		return Result{Data: allocation(b, allocationLength)}
	}
	if format == 0 && start != 0 && start != 1 && start != 0xaa {
		return d.check(5, 0x24, 0)
	}
	b := []byte{0, 0, 1, 1}
	appendTrack := func(track byte, lba uint64) bool {
		p := make([]byte, 8)
		p[1], p[2] = 0x14, track // ADR1, data track
		if cdb[1]&2 != 0 {
			msf, ok := tocMSF(lba)
			if !ok {
				return false
			}
			copy(p[5:8], msf[:])
		} else {
			if lba > 0xffffffff {
				return false
			}
			binary.BigEndian.PutUint32(p[4:], uint32(lba))
		}
		b = append(b, p...)
		return true
	}
	if format == 1 || start != 0xaa {
		if !appendTrack(1, 0) {
			return d.check(5, 0x24, 0)
		}
	}
	if format == 0 {
		if !appendTrack(0xaa, leadOut) {
			return d.check(5, 0x24, 0)
		}
	}
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	return Result{Data: allocation(b, allocationLength)}
}

func rawTOC(leadOut uint64) ([]byte, bool) {
	lead, ok := tocMSF(leadOut)
	if !ok {
		return nil, false
	}
	first, _ := tocMSF(0)
	const descSize = 11
	b := make([]byte, 4+4*descSize)
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	b[2], b[3] = 1, 1 // First and last complete session.
	for i, desc := range [...]struct {
		point byte
		pmsf  [3]byte
	}{
		{0xa0, [3]byte{1, 0, 0}}, // First track and data-disc type.
		{0xa1, [3]byte{1, 0, 0}}, // Last track.
		{0xa2, lead},             // Start of lead-out.
		{1, first},               // Start of the data track.
	} {
		p := b[4+i*descSize:]
		p[0], p[1], p[3] = 1, 0x14, desc.point
		copy(p[8:11], desc.pmsf[:])
	}
	return b, true
}

func tocMSF(lba uint64) ([3]byte, bool) {
	frames := lba + 150
	if frames/4500 > 255 {
		return [3]byte{}, false
	}
	return [3]byte{byte(frames / 4500), byte(frames / 75 % 60), byte(frames % 75)}, true
}
