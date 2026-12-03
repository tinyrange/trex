package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

const (
	componentDirectoryPages = 1024
	componentIndexPages     = 256
	componentFirstLeaf      = 16
)

// ComponentDirectory contains the written portions of the two V5R4 storage-
// management segments. Control is page 8, Leaves starts at page 16, and Index
// starts at page 1 of the companion segment.
type ComponentDirectory struct {
	Control, Leaves, Index storage.Reader
}

// NewComponentDirectory packs live 40-byte records and builds their radix-3
// index. Source order is immaterial. Each fence key is the first component
// page address in its leaf, and carries the same generation as that leaf.
func NewComponentDirectory(segment, indexSegment, firstFrame uint64, source storage.Reader) (*ComponentDirectory, error) {
	const maxLeaves = componentDirectoryPages - componentFirstLeaf
	if segment == 0 || segment&0xffffff != 0 || segment == indexSegment || source == nil || source.Size() < 40 || source.Size()%40 != 0 || source.Size() > maxLeaves*100*40 {
		return nil, fmt.Errorf("ibmi component directory: invalid segment or record stream")
	}
	raw := make([]byte, int(source.Size()))
	if _, err := readFullAt(source, raw, 0); err != nil {
		return nil, err
	}
	slots := make([][]byte, len(raw)/40)
	for i := range slots {
		slots[i] = raw[i*40 : (i+1)*40]
	}
	be := binary.BigEndian
	sort.Slice(slots, func(i, j int) bool { return be.Uint64(slots[i]) < be.Uint64(slots[j]) })
	for i := 1; i < len(slots); i++ {
		if be.Uint64(slots[i])&^0xfff == be.Uint64(slots[i-1])&^0xfff {
			return nil, fmt.Errorf("ibmi component directory: duplicate component page at slot %d", i)
		}
	}
	fill := max(64, (len(slots)+maxLeaves-1)/maxLeaves)
	var leaves bytes.Buffer
	var fences []componentFence
	var previous uint64
	for first := 0; first < len(slots); first += fill {
		addr := segment + uint64((componentFirstLeaf+len(fences))*PageBytes)
		group := slots[first:min(first+fill, len(slots))]
		page, err := NewComponentLeaf(segment, previous, 0, 1, group)
		if err != nil {
			return nil, err
		}
		leaves.Write(page)
		fences = append(fences, componentFence{be.Uint64(group[0]) &^ 0xfff, addr, 1})
		previous = addr
	}
	index, err := componentRadix(indexSegment, componentIndexPages, fences)
	if err != nil {
		return nil, err
	}
	control := make([]byte, PageBytes)
	be.PutUint64(control, 0xe2d440c3d6d4d740)
	be.PutUint64(control[8:], 0xc4c9d940c2d70000)
	be.PutUint64(control[0x10:], 0x1701000100000002)
	be.PutUint64(control[0x18:], indexSegment+PageBytes)
	be.PutUint64(control[0x20:], uint64(len(slots)))
	be.PutUint64(control[0x28:], uint64(len(fences)))
	be.PutUint64(control[0x30:], componentDirectoryPages)
	be.PutUint64(control[0x38:], 1)
	be.PutUint64(control[0x40:], previous)
	be.PutUint64(control[0x48:], uint64(len(slots)))
	next := componentFirstLeaf + len(fences)
	be.PutUint64(control[0x60:], 0x0101<<48|uint64((componentDirectoryPages-next)*PageBytes))
	be.PutUint64(control[0x68:], segment+uint64(next*PageBytes))
	be.PutUint64(control[0x230:], uint64(len(fences)))
	be.PutUint64(control[0x250:], 0x100000100)
	// The base page keeps the 24-byte static extent descriptor for itself.
	self, err := EncodeComponentEntry(ComponentEntry{Key: segment | 0x4a, Control: 0x80, Extents: []ComponentExtent{{Unit: 1, Frame: firstFrame, SizeCode: 29<<3 | 4}}})
	if err != nil {
		return nil, err
	}
	copy(control[0x800:0x818], self[:24])
	return &ComponentDirectory{bytes.NewReader(control), bytes.NewReader(leaves.Bytes()), bytes.NewReader(index)}, nil
}
