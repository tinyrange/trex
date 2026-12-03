// RS540-G storage-management component directory leaf pages.
package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

type ComponentExtent struct {
	Unit uint16 `json:"unit"`
	// Frame is the physical 4160-byte frame, including the reserved area.
	Frame    uint64 `json:"frame"`
	SizeCode uint8  `json:"size_code"`
	Flags    uint8  `json:"flags"`
}

type ComponentEntry struct {
	Key        uint64            `json:"key"`
	Attributes uint32            `json:"attributes"`
	Control    uint32            `json:"control"`
	Extents    []ComponentExtent `json:"extents"`
	Flags      uint64            `json:"flags"`
}

type ComponentLeaf struct {
	HeaderFlags uint32           `json:"header_flags"`
	HeaderCount uint16           `json:"header_count"`
	Segment     uint64           `json:"segment"`
	Previous    uint64           `json:"previous"`
	Slots       int              `json:"slots"`
	Entries     []ComponentEntry `json:"entries"`
}

// ReadComponentLeaf decodes the live entries of one V5R4 component directory
// page in key order. Both inactive slots and stale data beyond the slot count
// can retain valid-looking physical extent descriptors.
func ReadComponentLeaf(source storage.Reader) (*ComponentLeaf, error) {
	if source == nil || source.Size() != PageBytes {
		return nil, fmt.Errorf("ibmi component leaf: expected one 4096-byte page")
	}
	var page [PageBytes]byte
	if _, err := readFullAt(source, page[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	const start, stride = 0x60, 40
	live, slots := int(page[4]), int(page[5])
	if page[0] != 0x55 || live > slots || slots > (len(page)-start)/stride {
		return nil, fmt.Errorf("ibmi component leaf: invalid header or slot count")
	}
	leaf := &ComponentLeaf{
		HeaderFlags: be.Uint32(page[:]) & 0xffffff, HeaderCount: be.Uint16(page[6:]),
		Segment: be.Uint64(page[8:]), Previous: be.Uint64(page[16:]),
		Slots: slots, Entries: make([]ComponentEntry, 0, live),
	}
	var last uint64
	for i := 0; i < slots; i++ {
		r := page[start+i*stride:][:stride]
		key := be.Uint64(r)
		if i > 0 && key < last {
			return nil, fmt.Errorf("ibmi component leaf: unsorted key in slot %d", i)
		}
		last = key
		if key&0x800 != 0 {
			continue
		}
		entry := ComponentEntry{
			Key: key, Attributes: be.Uint32(r[8:]), Control: be.Uint32(r[12:]), Flags: be.Uint64(r[32:]),
		}
		for _, at := range []int{16, 24} {
			unit := be.Uint16(r[at:])
			if unit == 0 {
				if at == 16 || be.Uint64(r[at:]) != 0 {
					return nil, fmt.Errorf("ibmi component leaf: invalid extent in slot %d", i)
				}
				break
			}
			entry.Extents = append(entry.Extents, ComponentExtent{
				Unit: unit, Frame: uint64(be.Uint32(r[at+2:])) + 0x108,
				SizeCode: r[at+6], Flags: r[at+7],
			})
		}
		leaf.Entries = append(leaf.Entries, entry)
	}
	if len(leaf.Entries) != live {
		return nil, fmt.Errorf("ibmi component leaf: header declares %d live slots, found %d", live, len(leaf.Entries))
	}
	return leaf, nil
}

// EncodeComponentEntry writes the 40-byte live slot for one component. Frame
// numbers use the same physical coordinate system as ReadComponentLeaf.
func EncodeComponentEntry(e ComponentEntry) ([]byte, error) {
	if e.Key&0x800 != 0 || len(e.Extents) < 1 || len(e.Extents) > 2 {
		return nil, fmt.Errorf("ibmi component entry: expected a live key with one or two extents")
	}
	b := make([]byte, 40)
	be := binary.BigEndian
	be.PutUint64(b, e.Key)
	be.PutUint32(b[8:], e.Attributes)
	be.PutUint32(b[12:], e.Control)
	for i, extent := range e.Extents {
		if extent.Unit == 0 || extent.Frame < 0x108 || extent.Frame-0x108 > 0xffffffff {
			return nil, fmt.Errorf("ibmi component entry: invalid unit or frame in extent %d", i)
		}
		at := 16 + i*8
		be.PutUint16(b[at:], extent.Unit)
		be.PutUint32(b[at+2:], uint32(extent.Frame-0x108))
		b[at+6], b[at+7] = extent.SizeCode, extent.Flags
	}
	be.PutUint64(b[32:], e.Flags)
	return b, nil
}

// NewComponentLeaf builds a compact RS540 component directory leaf from live
// 40-byte slots in key order. headerFlags and headerCount are the fields at
// bytes 1..3 and 6..7 respectively. Unused slots and activity fields are zero.
func NewComponentLeaf(segment, previous uint64, headerFlags uint32, headerCount uint16, slots [][]byte) ([]byte, error) {
	const start, stride = 0x60, 40
	if segment == 0 || segment&0xffffff != 0 || (previous != 0 && (previous&^0xffffff != segment || previous&0xfff != 0)) || headerFlags > 0xffffff || len(slots) > (PageBytes-start)/stride {
		return nil, fmt.Errorf("ibmi component leaf: invalid segment, previous address, flags or slot count")
	}
	page := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint32(page, 0x55000000|headerFlags)
	page[4], page[5] = byte(len(slots)), byte(len(slots))
	be.PutUint16(page[6:], headerCount)
	be.PutUint64(page[8:], segment)
	be.PutUint64(page[16:], previous)
	var last uint64
	for i, slot := range slots {
		if len(slot) != stride {
			return nil, fmt.Errorf("ibmi component leaf: invalid slot size at %d", i)
		}
		key := be.Uint64(slot)
		if key&0x800 != 0 || i > 0 && key <= last {
			return nil, fmt.Errorf("ibmi component leaf: expected increasing live keys at slot %d", i)
		}
		last = key
		copy(page[start+stride*i:], slot)
	}
	if _, err := ReadComponentLeaf(bytes.NewReader(page)); err != nil {
		return nil, err
	}
	return page, nil
}
