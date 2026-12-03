package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
	"golang.org/x/text/encoding/charmap"
)

// FrameRange is relative to the first physical frame of the normal area.
type FrameRange struct {
	First uint32
	Count uint32
}

var normalBlockSizes = [...]uint32{1, 8, 16, 32, 64, 128, 256}

type freeLevel struct {
	blocks uint32
	count  uint32 // number of available blocks at this level
	offset int    // offset of the zero-bit count, followed by big-endian words
	first  uint32 // first available block, or blocks-1 if the level is empty
}

// NewNormalFreeSpaceMap builds the v4r05m00 normal-area map from occupied
// frame ranges. Free runs are represented by the largest aligned blocks that
// fit. Within each big-endian word the lowest bit names the lowest block.
func NewNormalFreeSpaceMap(unitFrames, segmentPages uint32, allocated []FrameRange) (storage.Reader, error) {
	if unitFrames == 0 || unitFrames%256 != 0 || segmentPages == 0 || segmentPages > 4096 {
		return nil, fmt.Errorf("ibmi free space map: invalid normal-area geometry")
	}
	var levels [len(normalBlockSizes)]freeLevel
	required := 0x100
	for i, size := range normalBlockSizes {
		n := unitFrames / size
		levels[i] = freeLevel{blocks: n, offset: required, first: n - 1}
		required += 8 + int((uint64(n)+63)/64)*8
	}
	if required > int(segmentPages)*PageBytes {
		return nil, fmt.Errorf("ibmi free space map: bitmaps exceed segment size")
	}

	gaps, err := normalFreeRanges(unitFrames, allocated)
	if err != nil {
		return nil, err
	}

	data := make([]byte, int(segmentPages)*PageBytes)
	title, err := charmap.CodePage037.NewEncoder().String("FREE SPACE MAP          v4r05m00FS Map Is New   UnitSize")
	if err != nil {
		return nil, err
	}
	copy(data[0x20:0x58], title)
	be := binary.BigEndian
	be.PutUint64(data[0x58:], uint64(unitFrames))
	be.PutUint32(data[0x68:], segmentPages)

	// The small-run cursors start at the first runs of two through seven
	// consecutive free single frames within one 256-frame allocation block.
	var hints [6]uint32
	for i := range hints {
		hints[i] = unitFrames - 1
	}
	// Emit free blocks in ascending order. The leveled bitmaps are disjoint.
	addFree := func(first, end uint32) {
		var singles uint32
		for first < end {
			i := len(normalBlockSizes) - 1
			for first%normalBlockSizes[i] != 0 || normalBlockSizes[i] > end-first {
				i--
			}
			size := normalBlockSizes[i]
			l := &levels[i]
			block := first / size
			word := data[l.offset+8+int(block/64)*8:]
			be.PutUint64(word, be.Uint64(word)|uint64(1)<<(block%64))
			if l.count == 0 {
				l.first = block
			}
			l.count++
			if size == 1 {
				if first%256 == 0 {
					singles = 0
				}
				singles++
				if singles >= 2 && singles <= 7 && hints[singles-2] == unitFrames-1 {
					hints[singles-2] = first + 1 - singles
				}
			} else {
				singles = 0
			}
			first += size
		}
	}
	for _, gap := range gaps {
		addFree(gap.First, gap.First+gap.Count)
	}

	for i, l := range levels {
		be.PutUint64(data[l.offset:], uint64(l.blocks-l.count))
		be.PutUint64(data[0xc8+i*8:], uint64(l.first))
	}
	for i, hint := range hints {
		be.PutUint32(data[0xb0+i*4:], hint)
	}
	return bytes.NewReader(data), nil
}

// normalFreeRanges returns disjoint ordered free intervals relative to the normal area.
func normalFreeRanges(unitFrames uint32, allocated []FrameRange) ([]FrameRange, error) {
	occupied := append([]FrameRange(nil), allocated...)
	sort.Slice(occupied, func(i, j int) bool { return occupied[i].First < occupied[j].First })
	var previousEnd uint32
	var gaps []FrameRange
	for _, r := range occupied {
		if r.Count == 0 || r.First < previousEnd || r.First >= unitFrames || r.Count > unitFrames-r.First {
			return nil, fmt.Errorf("ibmi free space map: invalid or overlapping range (%d,%d)", r.First, r.Count)
		}
		if r.First > previousEnd {
			gaps = append(gaps, FrameRange{previousEnd, r.First - previousEnd})
		}
		previousEnd = r.First + r.Count
	}

	if previousEnd < unitFrames {
		gaps = append(gaps, FrameRange{previousEnd, unitFrames - previousEnd})
	}
	return gaps, nil
}

// PlaceNormalExtents assigns physical ranges for RS540 small runs of one to
// seven frames and aligned power-of-two extents of eight to 256 frames.
// Larger requests are placed first to preserve alignment. Within a size class
// requests take the lowest available addresses in input order. On failure
// the caller's allocation and request lists are unchanged.
func PlaceNormalExtents(unitFrames uint32, allocated []FrameRange, sizes []uint32) ([]FrameRange, error) {
	if unitFrames == 0 || unitFrames%256 != 0 {
		return nil, fmt.Errorf("ibmi extent placement: invalid unit size")
	}
	gaps, err := normalFreeRanges(unitFrames, allocated)
	if err != nil {
		return nil, err
	}
	var bySize [257][]int
	for i, n := range sizes {
		if n == 0 || n > 256 || n >= 8 && n&(n-1) != 0 {
			return nil, fmt.Errorf("ibmi extent placement: invalid extent of %d frames", n)
		}
		bySize[n] = append(bySize[n], i)
	}
	placed := make([]FrameRange, len(sizes))
	for n := uint32(256); n > 0; n-- {
		requests := bySize[n]
		if len(requests) == 0 {
			continue
		}
		var remaining []FrameRange
		for _, gap := range gaps {
			first, end := gap.First, gap.First+gap.Count
			if len(requests) == 0 || gap.Count < n {
				remaining = append(remaining, gap)
				continue
			}
			if n >= 8 {
				padding := -first & (n - 1)
				if padding > gap.Count-n {
					remaining = append(remaining, gap)
					continue
				}
				if padding != 0 {
					remaining = append(remaining, FrameRange{first, padding})
					first += padding
				}
			}
			for len(requests) > 0 && end-first >= n {
				// Like the larger aligned extents, a small run must fit
				// inside one top-level free-space block.
				left := 256 - first%256
				if left < n {
					remaining = append(remaining, FrameRange{first, left})
					first += left
					continue
				}
				placed[requests[0]] = FrameRange{first, n}
				requests = requests[1:]
				first += n
			}
			if first < end {
				remaining = append(remaining, FrameRange{first, end - first})
			}
		}
		if len(requests) != 0 {
			return nil, fmt.Errorf("ibmi extent placement: no space for %d-frame extent %d", n, requests[0])
		}
		gaps = remaining
	}
	return placed, nil
}
