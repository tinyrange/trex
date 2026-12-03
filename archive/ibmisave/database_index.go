package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"

	starfile "github.com/tinyrange/trex/storage/star"
)

func validIndexMemberOffset(size uint32, offset uint64) bool {
	// The larger SQL access paths can point 16 bytes past the ordinary
	// member handle to the member's file-chain entry.
	return offset == 0xd00 || size == 33*pageSize && offset == 0xd10
}

// RestoreMemberIndexSpace relocates the two-page associated space of an RS540
// 0c90 access path. Bindings map saved segment bases to installed segment bases.
// Returned tag offsets are relative to the body, starting on the second page.
func (o Object) RestoreMemberIndexSpace(bindings map[uint64]uint64) ([]byte, []int, error) {
	if o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) || o.Type != 0x0c90 || (len(o.Sections) != 2 && len(o.Sections) != 3) {
		return nil, nil, fmt.Errorf("ibmi save: expected RS540 database index with associated space")
	}
	p, s := o.Sections[0], o.Sections[len(o.Sections)-1]
	if p.Data == nil || p.LogicalSize < pageSize || p.Data.Size() != int64(p.LogicalSize) ||
		s.Data == nil || s.LogicalSize != 2*pageSize || s.Data.Size() != 2*pageSize {
		return nil, nil, fmt.Errorf("ibmi save: invalid database index section lengths")
	}
	var h [66]byte
	if _, err := starfile.ReadFullAt(p.Data, h[:], 0); err != nil {
		return nil, nil, err
	}
	data, err := starfile.ReadAll(s.Data)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint16(h[:]) != 1 || uint32(be.Uint16(h[2:]))*512 != p.LogicalSize ||
		be.Uint64(h[8:]) != p.Address || be.Uint64(h[24:]) != s.Address+pageSize ||
		be.Uint16(h[34:]) != o.Type || !bytes.Equal(h[36:], o.RawName) ||
		be.Uint64(data) != 0x0002001003800090 || be.Uint64(data[8:]) != p.Address ||
		be.Uint64(data[16:]) != 1<<48 || be.Uint64(data[24:]) != s.Address+pageSize {
		return nil, nil, fmt.Errorf("ibmi save: inconsistent database index headers")
	}
	seen := make(map[uint64]bool)
	bind := func(at int, src, offset uint64) error {
		dest := bindings[src]
		if src == 0 || dest == 0 || (src|dest)&segmentOffsetMask != 0 || seen[dest] ||
			be.Uint64(data[at:]) != src+offset {
			return fmt.Errorf("ibmi save: invalid database index binding at %#x for %#x", at, src)
		}
		seen[dest] = true
		be.PutUint64(data[at:], dest+offset)
		return nil
	}
	if err := bind(8, p.Address, 0); err != nil {
		return nil, nil, err
	}
	if err := bind(24, s.Address, pageSize); err != nil {
		return nil, nil, err
	}
	var tags []int
	for i, offset := range [...]uint64{0xd00, 0x1900} {
		pos := i * 16
		at := pageSize + pos
		ptr := be.Uint64(data[at+8:])
		if i == 0 {
			offset = ptr & segmentOffsetMask
			if !validIndexMemberOffset(p.LogicalSize, offset) {
				return nil, nil, fmt.Errorf("ibmi save: unsupported database index member offset %#x", offset)
			}
		}
		if be.Uint64(data[at:]) != 0 {
			return nil, nil, fmt.Errorf("ibmi save: unsupported database index pointer at %#x", at)
		}
		if i == 1 && ptr == 0 {
			continue
		}
		if err := bind(at+8, ptr&^segmentOffsetMask, offset); err != nil {
			return nil, nil, err
		}
		tags = append(tags, pos)
	}
	return data, tags, nil
}

// A shared implicit index has a tagged directory of its member handles.
func memberIndexDirectory(space []byte, members []uint64, owner, restored uint64) ([]byte, error) {
	be := binary.BigEndian
	link := be.Uint64(space[pageSize+24:])
	if link&segmentOffsetMask != 0x1900 || len(members) < 2 || len(members) > 0xffff || owner == 0 || owner&segmentOffsetMask != 0 || members[0]+0xd00 != be.Uint64(space[pageSize+8:]) {
		return nil, fmt.Errorf("ibmi save: invalid shared access-path directory")
	}
	seen := map[uint64]bool{0: true, owner: true, link &^ segmentOffsetMask: true}
	handles := make([]uint64, len(members))
	for i, addr := range members {
		if seen[addr] || addr&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: invalid shared access-path member")
		}
		seen[addr] = true
		handles[i] = addr + 0xd00
	}
	return databaseSharingDirectory("IMP-ACCESS-SHARING DIRECTORY", 6, link&^segmentOffsetMask, owner, restored, handles), nil
}

func singleSegmentIndexSize(size uint32) bool {
	return size == 5*pageSize || size == 7*pageSize || size == 13*pageSize || size == 17*pageSize || size == 33*pageSize
}

// The 001c continuation holds index leaves and names the primary segment.
func (o Object) restoreIndexExtent(index uint64) ([]byte, error) {
	if len(o.Sections) != 3 || index == 0 || index&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid index continuation placement")
	}
	s := o.Sections[1]
	if s.Data == nil || s.LogicalSize < pageSize || s.LogicalSize%pageSize != 0 || s.LogicalSize > 1<<24 || s.Data.Size() != int64(s.LogicalSize) {
		return nil, fmt.Errorf("ibmi save: invalid continuation extent length")
	}
	data, err := starfile.ReadAll(s.Data)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint16(data) != 0x1c || uint32(be.Uint16(data[2:]))*512 != s.LogicalSize || be.Uint32(data[4:]) != 0x03b400a4 || be.Uint64(data[8:]) != o.Sections[0].Address {
		return nil, fmt.Errorf("ibmi save: invalid continuation extent header")
	}
	be.PutUint64(data[8:], index)
	return data, nil
}

// RestoreMemberIndex restores a single-segment RS540 access path
// and its associated space. In addition to the space bindings, the caller
// supplies bindings for the saved owner and each 0b90 record-storage primary.
func (o Object) RestoreMemberIndex(bindings map[uint64]uint64, restored uint64, userLibrary bool) (primary, space []byte, spaceTags []int, err error) {
	if len(o.Sections) != 2 {
		return nil, nil, nil, fmt.Errorf("ibmi save: expected a single-segment access path")
	}
	return o.restoreMemberIndex(bindings, restored, userLibrary)
}

func (o Object) restoreMemberIndex(bindings map[uint64]uint64, restored uint64, userLibrary bool) (primary, space []byte, spaceTags []int, err error) {
	space, spaceTags, err = o.RestoreMemberIndexSpace(bindings)
	if err != nil {
		return nil, nil, nil, err
	}
	p := o.Sections[0]
	if p.LogicalSize < 2*pageSize || p.LogicalSize > 1<<24 || p.LogicalSize%pageSize != 0 {
		return nil, nil, nil, fmt.Errorf("ibmi save: invalid database index size %d", p.LogicalSize)
	}
	h, err := starfile.ReadAll(p.Data)
	if err != nil {
		return nil, nil, nil, err
	}
	be := binary.BigEndian
	self := func(at int) uint64 { return be.Uint64(h[at:]) - p.Address }
	machine := self(0x138)
	if be.Uint32(h[4:]) != 0x03b40034 || be.Uint64(h[0x68:]) != 0 || be.Uint64(h[0xe0:]) != 0 ||
		machine < 0x800 || machine%512 != 0 || machine > uint64(len(h))-0x800 {
		return nil, nil, nil, fmt.Errorf("ibmi save: invalid database access-path control offset")
	}
	mach := h[machine:]
	dest := bindings[p.Address]
	short := be.Uint64(mach) == 0xeaea0401
	pages := uint64(p.LogicalSize) / pageSize
	extended := len(o.Sections) == 3
	if extended {
		pages += uint64(o.Sections[1].LogicalSize) / pageSize
	}
	if be.Uint64(mach[0x20:]) != pages || be.Uint64(mach[8:]) != 0xd4c1c3c8c9d5c4e7 || short && extended {
		return nil, nil, nil, fmt.Errorf("ibmi save: unsupported database access-path control block")
	}
	if short {
		if machine+0x800 > pageSize || self(int(machine)+0x80) != pageSize {
			return nil, nil, nil, fmt.Errorf("ibmi save: invalid 0401 database index root")
		}
		if err := relocateShortIndex(mach, p.Address, dest, uint64(len(h))); err != nil {
			return nil, nil, nil, err
		}
	} else {
		if !singleSegmentIndexSize(p.LogicalSize) || be.Uint64(mach) != 0xf9f90402 {
			return nil, nil, nil, fmt.Errorf("ibmi save: unsupported database index size or control version")
		}
		table := uint64(p.LogicalSize) - pageSize
		root := uint64(1) << (bits.Len64(table-1) - 1)
		segment := be.Uint64(h[table:])
		segments := len(o.Sections) - 1
		if machine+0x800 > root || self(int(machine)+0x80) != root || self(int(machine)+0xd0) != table ||
			(segment != p.Address+1 && segment != p.Address+0x1a) || be.Uint64(mach[0xd8:]) != uint64(segments) || len(bytes.Trim(h[table+8*uint64(segments):], "\x00")) != 0 {
			return nil, nil, nil, fmt.Errorf("ibmi save: unsupported database index segment table")
		}
		if extended {
			src := o.Sections[1].Address
			dst := bindings[src]
			if src == 0 || dst == 0 || (src|dst)&segmentOffsetMask != 0 || (be.Uint64(h[table+8:]) != src+1 && be.Uint64(h[table+8:]) != src+0x1a) {
				return nil, nil, nil, fmt.Errorf("ibmi save: invalid database index continuation")
			}
			high := be.Uint64(mach[0x88:]) - src
			if high > uint64(o.Sections[1].LogicalSize) || high%pageSize != 0 {
				return nil, nil, nil, fmt.Errorf("ibmi save: invalid continuation high-water address")
			}
			be.PutUint64(mach[0x88:], dst+high)
			be.PutUint64(h[table+8:], dst+1)
		}
		be.PutUint64(mach[0x80:], dest+root)
		be.PutUint64(mach[0xd0:], dest+table)
		be.PutUint64(h[table:], dest+1)
	}
	used := map[uint64]uint64{dest: 0, bindings[o.Sections[len(o.Sections)-1].Address]: 0}
	if extended {
		used[bindings[o.Sections[1].Address]] = 0
	}
	for _, pos := range spaceTags {
		used[be.Uint64(space[pageSize+pos+8:])&^segmentOffsetMask] = 0
	}
	bind := func(at int) error {
		saved := be.Uint64(h[at:])
		bound := bindings[saved]
		prev, seen := used[bound]
		if bound == 0 || saved == 0 || (bound|saved)&segmentOffsetMask != 0 || seen && prev != saved {
			return fmt.Errorf("ibmi save: missing or overlapping index binding at %#x", at)
		}
		used[bound] = saved
		be.PutUint64(h[at:], bound)
		return nil
	}
	if err := bind(0x58); err != nil {
		return nil, nil, nil, err
	}
	used[be.Uint64(h[0x58:])] = 0
	// Each format has a ten-byte mask directory entry and a 128-byte
	// record control. Several formats can use the same physical file.
	count := int(be.Uint32(h[0x124:]))
	controls := self(0x140)
	maskStart := 0x600
	links := []int{8, 0x70, 0x138, 0x140, 0x1a0}
	if be.Uint64(h[0x148:]) != 0 {
		// The optional 256-byte collating sequence precedes the format masks.
		if self(0x148) != uint64(maskStart) {
			return nil, nil, nil, fmt.Errorf("ibmi save: invalid access-path collating sequence")
		}
		maskStart += 256
		links = append(links, 0x148)
	}
	// Some private indexes kept their one-field mask in the transient
	// open object. Reconstruct the ordinary resident directory in front
	// of the control so a cold image has no dependency on that object.
	temp := be.Uint64(h[0x1b8:])
	if count == 1 && controls == uint64(maskStart) && temp != 0 && temp&segmentOffsetMask == 0 && be.Uint64(h[0x1a0:]) == temp+0x480 {
		table := controls + 128
		end := table + 0x30
		if end+16 > machine || self(int(controls)+0x30) != table || be.Uint64(h[controls+0x18:]) != 1 || be.Uint16(h[table+8:]) != 1 || len(bytes.Trim(h[end:end+16], "\x00")) != 0 || be.Uint64(h[0x170:]) != 0 || be.Uint64(h[0x178:]) != 0 {
			return nil, nil, nil, fmt.Errorf("ibmi save: invalid transient access-path mask")
		}
		copy(h[controls+16:end+16], h[controls:end])
		clear(h[controls : controls+16])
		be.PutUint64(h[0x1a0:], p.Address+controls)
		be.PutUint64(h[controls:], p.Address+controls+10)
		be.PutUint16(h[controls+8:], 1)
		h[controls+10] = 0x80
		controls += 16
		be.PutUint64(h[0x140:], p.Address+controls)
		be.PutUint64(h[controls+0x30:], p.Address+table+16)
	}
	if count <= 0 || count > int(machine)/128 || self(0x1a0) != uint64(maskStart) ||
		controls < uint64(maskStart+count*10) || controls > machine-uint64(count*128) {
		return nil, nil, nil, fmt.Errorf("ibmi save: inconsistent access-path format directory")
	}
	for i := 0; i < count; i++ {
		mask, at := maskStart+i*10, int(controls)+i*128
		if self(mask) < uint64(maskStart+count*10) || self(mask) >= controls || self(at+0x30) >= machine ||
			be.Uint64(h[at+8:]) != be.Uint64(h[at:])+0x400 {
			return nil, nil, nil, fmt.Errorf("ibmi save: invalid access-path format %d", i)
		}
		if err := bind(at); err != nil {
			return nil, nil, nil, err
		}
		be.PutUint64(h[at+8:], be.Uint64(h[at:])+0x400)
		be.PutUint16(h[at+0x42:], 0)
		links = append(links, mask, at+0x30)
	}
	// Selected formats carry a method directory and a second directory
	// of predicate records. Empty predicate slots have no links.
	methods, predicates := self(0x170), self(0x178)
	if be.Uint64(h[0x170:]) != 0 || be.Uint64(h[0x178:]) != 0 {
		if methods < controls+uint64(count*128) || methods > machine-uint64(count*128) ||
			predicates < methods+uint64(count*128) || predicates > machine || uint64(count*0xc0) > machine-predicates {
			return nil, nil, nil, fmt.Errorf("ibmi save: invalid access-path selection directories")
		}
		links = append(links, 0x170, 0x178)
		for i := 0; i < count; i++ {
			m, pred := int(methods)+i*128, int(predicates)+i*0xc0
			for _, at := range []int{m, m + 8, m + 0x20, pred, pred + 0x48, pred + 0x50} {
				if be.Uint64(h[at:]) == 0 {
					continue
				}
				if self(at) >= machine {
					return nil, nil, nil, fmt.Errorf("ibmi save: invalid selection link at %#x", at)
				}
				links = append(links, at)
			}
			if be.Uint64(h[pred+0x48:]) != 0 {
				data := self(pred + 0x48)
				if data > machine-0x20 || self(int(data)+0x18) != self(pred+0x50) {
					return nil, nil, nil, fmt.Errorf("ibmi save: invalid predicate operand directory")
				}
				links = append(links, int(data)+0x18)
			}
		}
	}
	for _, at := range links {
		delta := self(at)
		if delta >= uint64(p.LogicalSize) {
			return nil, nil, nil, fmt.Errorf("ibmi save: database index pointer outside primary at %#x", at)
		}
		be.PutUint64(h[at:], dest+delta)
	}
	be.PutUint64(h[24:], be.Uint64(space[24:]))
	be.PutUint64(h[0x80:], restored)
	be.PutUint64(h[0x118:], restored)
	be.PutUint16(h[0xa6:], 1)
	be.PutUint32(h[0xf0:], 1<<16)
	clear(h[0x100:0x104])
	h[0x106] |= 2
	be.PutUint16(h[0x10e:], 0)
	// Cold segment and locks. The saved LIC return addresses in the machine index
	// describe prior operations on the distribution machine.
	be.PutUint64(h[0x1b8:], 0)
	if userLibrary {
		h[0x1c9] |= 2
	}
	h[0x208] |= 0x40
	be.PutUint64(h[0x410:], 0)
	be.PutUint64(h[0x440:], 1)
	be.PutUint64(mach[0x28:], 1)
	if short {
		clear(mach[0xd0:0xd8])
		clear(mach[0xf8:0x100])
		be.PutUint64(mach[0x148:], 1)
	} else {
		clear(mach[0xe8:0xf8])
		be.PutUint64(mach[0x508:], 0)
		be.PutUint64(mach[0x608:], 0)
	}
	return h, space, spaceTags, nil
}

// PAGESIZE(*KEYLEN) reserves two logical index pages and a trailer.
func keyLengthIndexSize(width int) int {
	switch {
	case width <= 500:
		return 5 * pageSize
	case width <= 1000:
		return 9 * pageSize
	case width <= 2000:
		return 17 * pageSize
	default:
		return 33 * pageSize
	}
}
