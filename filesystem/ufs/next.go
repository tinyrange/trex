// NeXT's version 3 disk label describes a UFS partition relative to the front
// porch. Layout follows sys/sys/bootblock.h (next68k_disklabel).
package ufs

import (
	"encoding/binary"
	"fmt"

	starfile "github.com/tinyrange/trex/storage/star"
)

const nextPCLabel = 15 * 512

// The PC bootstrap records the label sector number after checksumming it.
func nextLabelChecksum(label []byte) uint16 {
	var sum uint32
	for i := 0; i < 558; i += 2 {
		if i != 4 && i != 6 {
			sum += uint32(binary.BigEndian.Uint16(label[i:]))
		}
	}
	return uint16(sum + (sum >> 16))
}

func nextLabelOffset(f starfile.File) (int64, bool) {
	var magic [4]byte
	for _, off := range []int64{0, nextPCLabel} {
		if n, _ := f.ReadAt(magic[:], off); n == len(magic) && string(magic[:]) == "dlV3" {
			return off, true
		}
	}
	return 0, false
}

func nextRoot(f starfile.File) (starfile.File, error) {
	const partitions = 190
	const checksum = partitions + 8*46
	var label [checksum + 2]byte
	off, ok := nextLabelOffset(f)
	if !ok {
		return nil, fmt.Errorf("NeXT disk label missing")
	}
	if _, err := starfile.ReadFullAt(f, label[:], off); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	// The PC boot media store the label sector number after calculating the checksum.
	if be.Uint32(label[4:]) != uint32(off/512) {
		return nil, fmt.Errorf("NeXT disk label: wrong block number")
	}
	if nextLabelChecksum(label[:]) != be.Uint16(label[checksum:]) {
		return nil, fmt.Errorf("NeXT disk label: bad checksum")
	}
	root := int(label[188]) - 'a'
	if root < 0 || root >= 8 {
		return nil, fmt.Errorf("NeXT disk label: invalid root partition")
	}
	sector := int64(be.Uint32(label[92:]))
	if sector < 512 || sector > 65536 || sector&(sector-1) != 0 {
		return nil, fmt.Errorf("NeXT disk label: invalid sector size")
	}
	front := int16(be.Uint16(label[112:]))
	entry := label[partitions+46*root:]
	start, count := int32(be.Uint32(entry)), int32(be.Uint32(entry[4:]))
	offset, n := (int64(front)+int64(start))*sector, int64(count)*sector
	if front < 0 || start < 0 || count <= 0 || offset > f.Size() || n > f.Size()-offset {
		return nil, fmt.Errorf("NeXT disk label: root partition outside media")
	}
	return &starfile.Slice{Name: "NeXT root", Base: f, Offset: offset, Length: n}, nil
}
