package openbsd

import (
	"encoding/binary"
	"fmt"
)

// Slot is one partition of a disklabel to build. Start and Sectors are
// absolute disk sectors. Type 7 is FFS; 1 is swap.
type Slot struct {
	Index          int
	Start, Sectors uint64
	Type           uint8
}

// Build returns a little-endian version-1 disklabel (the 404-byte header and
// partition table for 16 slots) for a disk of the given 512-byte sectors. The
// OpenBSD area runs from boundStart to boundEnd. Slot c covers the whole disk
// unless a slot with index 2 is given. FFS slots leave their block geometry
// unspecified: the file system's superblock defines it.
func Build(sectors, boundStart, boundEnd uint64, uid [8]byte, slots []Slot) ([]byte, error) {
	const count = 16
	if sectors == 0 || sectors >= 1<<48 || boundStart > boundEnd || boundEnd > sectors {
		return nil, fmt.Errorf("openbsd label: invalid disk bounds")
	}
	b := make([]byte, headerSize+count*partitionSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], magic)
	le.PutUint16(b[4:], 4) // DTYPE_SCSI
	copy(b[8:24], "SCSI disk")
	copy(b[24:40], "TinyRangeX")
	le.PutUint32(b[40:], 512)
	le.PutUint32(b[44:], 63)
	le.PutUint32(b[48:], 255)
	le.PutUint32(b[52:], uint32(min(sectors/(63*255), 1<<32-1)))
	le.PutUint32(b[56:], 63*255)
	le.PutUint32(b[60:], uint32(sectors))
	copy(b[64:72], uid[:])
	le.PutUint16(b[76:], uint16(boundStart>>32))
	le.PutUint16(b[78:], uint16(boundEnd>>32))
	le.PutUint32(b[80:], uint32(boundStart))
	le.PutUint32(b[84:], uint32(boundEnd))
	le.PutUint16(b[112:], uint16(sectors>>32))
	le.PutUint16(b[114:], 1)
	le.PutUint32(b[132:], magic)
	le.PutUint16(b[138:], count)
	le.PutUint32(b[140:], 8192)
	le.PutUint32(b[144:], 65536)
	put := func(s Slot) error {
		if s.Index < 0 || s.Index >= count || s.Start >= 1<<48 || s.Sectors >= 1<<48 || s.Start+s.Sectors > sectors {
			return fmt.Errorf("openbsd label: invalid slot %d", s.Index)
		}
		p := b[headerSize+s.Index*partitionSize:]
		le.PutUint32(p[0:], uint32(s.Sectors))
		le.PutUint32(p[4:], uint32(s.Start))
		le.PutUint16(p[8:], uint16(s.Start>>32))
		le.PutUint16(p[10:], uint16(s.Sectors>>32))
		p[12] = s.Type
		return nil
	}
	if err := put(Slot{Index: 2, Start: 0, Sectors: sectors}); err != nil {
		return nil, err
	}
	for _, s := range slots {
		if err := put(s); err != nil {
			return nil, err
		}
	}
	var sum uint16
	for i := 0; i < len(b); i += 2 {
		sum ^= le.Uint16(b[i:])
	}
	le.PutUint16(b[136:], sum)
	return b, nil
}
