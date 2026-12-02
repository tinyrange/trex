// Package prep reads PReP firmware boot media.
package prep

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

// Image is the firmware load extent in a type-0x41 partition. Entry is a
// byte offset in that extent. MBR sector numbers use 512 bytes even on CDs.
type Image struct {
	Data     storage.Reader
	Entry    uint32
	StartLBA uint32
}

func Open(source storage.Reader) (*Image, error) {
	media := io.NewSectionReader(source, 0, source.Size())
	var mbr [512]byte
	if _, err := io.ReadFull(media, mbr[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(mbr[510:]) != 0xaa55 {
		return nil, fmt.Errorf("PReP: missing MBR signature")
	}
	var part []byte
	for i := 446; i < 510; i += 16 {
		if mbr[i+4] == 0x41 {
			if part != nil && !bytes.Equal(part[8:16], mbr[i+8:i+16]) {
				return nil, fmt.Errorf("PReP: ambiguous boot partition")
			}
			part = mbr[i : i+16]
		}
	}
	if part == nil {
		return nil, fmt.Errorf("PReP: missing boot partition")
	}
	lba := binary.LittleEndian.Uint32(part[8:])
	start := int64(lba) * 512
	sectors := int64(binary.LittleEndian.Uint32(part[12:]))
	if start > source.Size() || sectors*512 > source.Size()-start {
		return nil, fmt.Errorf("PReP: partition exceeds media")
	}
	var header [8]byte
	if _, err := io.ReadFull(io.NewSectionReader(media, start+512, 8), header[:]); err != nil {
		return nil, err
	}
	entry := binary.LittleEndian.Uint32(header[:])
	length := int64(binary.LittleEndian.Uint32(header[4:]))
	// The 4.1.5 install CD leaves the sector count zero. Its embedded
	// extent must still fit in the source and contain the entry word.
	// On an installed AIX disk the normal and service entries may alias
	// the same ROS prefix. The embedded image includes the following AIX
	// kernel and RAM filesystem, described by the IBM IPL record.
	if binary.BigEndian.Uint32(mbr[:4]) == 0xc9c2d4c1 && binary.BigEndian.Uint32(mbr[48:52]) == lba {
		bootLV := int64(binary.BigEndian.Uint32(mbr[52:56]))
		if bootLV > sectors && bootLV*512 <= source.Size()-start {
			sectors = bootLV
		}
	}
	if entry < 1024 || entry&3 != 0 || int64(entry)+4 > length || length > source.Size()-start || sectors != 0 && length > sectors*512 {
		return nil, fmt.Errorf("PReP: invalid entry %#x or load extent %#x", entry, length)
	}
	return &Image{Data: io.NewSectionReader(source, start, length), Entry: entry, StartLBA: lba}, nil
}
