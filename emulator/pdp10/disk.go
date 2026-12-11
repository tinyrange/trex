// Package pdp10 implements hardware and media support for the DEC KS10.
package pdp10

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	wordMask          = 1<<36 - 1
	halfMask          = 1<<18 - 1
	wordsPerSector    = 128
	sectorsPerTrack   = 20
	tracksPerCylinder = 19
	cylinders         = 815
	sectorBytes       = wordsPerSector * 8
	pageWords         = 512
	bootAddress       = 0o1000
	homeSignature     = 0o505755 // SIXBIT /HOM/
)

func sectorNumber(address uint64) (int64, error) {
	cylinder := address >> 24
	track := address >> 8 & 0x1f
	sector := address & 0x1f
	if cylinder >= cylinders || track >= tracksPerCylinder || sector >= sectorsPerTrack ||
		address&0x00ffe0e0 != 0 {
		return 0, fmt.Errorf("RP06: invalid disk address %012o", address)
	}
	return int64((cylinder*tracksPerCylinder+track)*sectorsPerTrack + sector), nil
}

func readWords(pack storage.Reader, sector int64, destination []uint64) error {
	buf := make([]byte, len(destination)*8)
	if _, err := io.ReadFull(io.NewSectionReader(pack, sector*sectorBytes, int64(len(buf))), buf); err != nil {
		return fmt.Errorf("RP06 sector %d: %w", sector, err)
	}
	for index := range destination {
		value := binary.LittleEndian.Uint64(buf[index*8:])
		if value > wordMask {
			return fmt.Errorf("RP06 sector %d word %d: invalid 36-bit word %x", sector, index, value)
		}
		destination[index] = value
	}
	return nil
}

// readBootstrap follows the KS10 disk boot ROM's primary and alternate
// home-block locations and returns the original monitor bootstrap page.
func readBootstrap(pack storage.Reader) ([pageWords]uint64, error) {
	var page [pageWords]uint64
	for _, sector := range []int64{1, 0o10, 0o12} {
		if err := readWords(pack, sector, page[:]); err != nil {
			return page, err
		}
		if page[0]>>18 != homeSignature {
			continue
		}
		for _, pointer := range []int{0o103, 4} {
			if page[pointer] == 0 {
				return page, fmt.Errorf("RP06 sector %d: missing bootstrap pointer at word %o", sector, pointer)
			}
			next, err := sectorNumber(page[pointer])
			if err != nil {
				return page, err
			}
			if err := readWords(pack, next, page[:]); err != nil {
				return page, err
			}
		}
		return page, nil
	}
	return page, fmt.Errorf("RP06: no valid home block")
}
