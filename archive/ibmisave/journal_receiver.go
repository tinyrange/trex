package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/binary/ibmidasd"
	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
)

// A receiver stream starts with a 64-byte header. The first word of each
// entry is the previous entry's length. The final length word survives even
// when there is no following entry. The five streams interleave by sequence.
func receiverStreamEnd(data []byte, stream int, first, last uint64) (int, bool, error) {
	be := binary.BigEndian
	pos, previous, committed := 0x40, 0, 0x40
	lastSeen := false
	for seq := first + uint64(stream-1); ; seq += 5 {
		if pos > len(data)-8 || int(be.Uint32(data[pos:])) != previous {
			return 0, false, fmt.Errorf("ibmi save: invalid journal entry boundary at %#x", pos)
		}
		size := int(be.Uint32(data[pos+4:]))
		if size == 0 {
			return committed, lastSeen, nil
		}
		if size < 16 || size > len(data)-pos-8 || be.Uint64(data[pos+8:]) != seq {
			return 0, false, fmt.Errorf("ibmi save: invalid journal entry in stream %d at %#x", stream, pos)
		}
		pos += size
		previous = size
		if seq <= last {
			committed = pos
		}
		if seq == last {
			lastSeen = true
		}
	}
}

// restoreJournalReceiver reconstructs a detached RS540 distribution receiver.
// journalSlot identifies its 64-byte directory entry in the installed 0901.
// The 0ea6 receiver index is independent of the nine saved receiver sections.
func (o Object) restoreJournalReceiver(addresses []uint64, library, owner, journalSlot, receiverIndex, restored uint64) ([]databaseSegment, error) {
	be := binary.BigEndian
	if o.Type != 0x701 || o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) || len(o.Sections) != 9 || len(addresses) != 9 {
		return nil, fmt.Errorf("ibmi save: expected nine-section RS540 journal receiver")
	}
	slot := journalSlot & segmentOffsetMask
	if slot < 0x340 || slot >= pageSize || slot%64 != 0 {
		return nil, fmt.Errorf("ibmi save: invalid receiver slot in journal")
	}
	used := map[uint64]bool{}
	for _, v := range append([]uint64{library, owner, journalSlot - slot, receiverIndex}, addresses...) {
		if v == 0 || v&segmentOffsetMask != 0 || used[v] {
			return nil, fmt.Errorf("ibmi save: invalid or overlapping receiver placement")
		}
		used[v] = true
	}
	sections := make([]databaseSegment, 9)
	kinds := [9]uint16{1, 0x26, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x27, 2}
	pages := [9]int{3, 1, 2, 2, 2, 2, 2, 8, 5}
	orig := o.Sections[0].Address
	saved := map[uint64]bool{}
	for i, s := range o.Sections {
		length := pages[i] * pageSize
		stored := length
		if kinds[i] == 0xc {
			stored = pageSize
		}
		if s.Data == nil || s.Data.Size() != int64(stored) || s.LogicalSize != uint32(length) || s.Address == 0 || s.Address&segmentOffsetMask != 0 || saved[s.Address] {
			return nil, fmt.Errorf("ibmi save: invalid journal receiver section %d", i)
		}
		saved[s.Address] = true
		data := make([]byte, length)
		if _, err := star.ReadFullAt(s.Data, data[:stored], 0); err != nil {
			return nil, err
		}
		if be.Uint16(data) != kinds[i] || int(be.Uint16(data[2:]))*512 != length || be.Uint64(data[8:]) != orig {
			return nil, fmt.Errorf("ibmi save: inconsistent journal receiver header %d", i)
		}
		be.PutUint64(data[8:], addresses[0])
		if i < 8 {
			be.PutUint32(data[4:], 0x039000b4)
		}
		sections[i] = databaseSegment{address: addresses[i], data: data}
	}
	h, dir, space := sections[0].data, sections[1].data, sections[8].data
	if be.Uint16(h[34:]) != o.Type || !bytes.Equal(h[36:66], o.RawName) || be.Uint64(h[24:]) != o.Sections[8].Address+0x4000 ||
		be.Uint64(space[24:]) != be.Uint64(h[24:]) || be.Uint64(space[0x4018:])&segmentOffsetMask != 0x900 || be.Uint64(space[0x41d8:])&segmentOffsetMask != 0xe00 {
		return nil, fmt.Errorf("ibmi save: invalid receiver identity or associated space")
	}
	// In these RS540 distribution receivers the detached history ends at
	// the sequence corresponding to the saved subject count. The record
	// pages retain later entries outside the restored high-water marks.
	first, last := be.Uint64(h[0x250:]), uint64(be.Uint32(space[0x40e0:]))
	if first == 0 || first > last || last > be.Uint64(h[0x258:]) || last != uint64(be.Uint32(space[0x40e4:])) {
		return nil, fmt.Errorf("ibmi save: inconsistent receiver sequence limits")
	}
	finalStream := 0
	for i := range 5 {
		k := i + 2
		s := sections[k].data
		row := h[0x400+64*i:]
		old := o.Sections[k].Address
		if int(be.Uint16(s[0x20:])) != i+1 || be.Uint64(dir[0x100+8*i:]) != old || be.Uint64(row)&^segmentOffsetMask != old {
			return nil, fmt.Errorf("ibmi save: invalid receiver stream directory entry %d", i+1)
		}
		end, found, err := receiverStreamEnd(s[:pageSize], i+1, first, last)
		if err != nil {
			return nil, err
		}
		if found {
			finalStream = i + 1
		}
		be.PutUint64(s[16:], 1<<48)
		be.PutUint64(dir[0x100+8*i:], addresses[k])
		for _, pos := range []int{0, 8, 16, 24} {
			be.PutUint64(row[pos:], addresses[k])
		}
		be.PutUint64(row[8:], addresses[k]+uint64(end))
	}
	if finalStream == 0 {
		return nil, fmt.Errorf("ibmi save: receiver ends before saved sequence %d", last)
	}
	// Rebind the cursors that remain live on the detached primary.
	for _, link := range []struct{ at, section int }{{0x70, 0}, {0x110, 0}, {0x118, 0}, {0x120, 0}, {0x128, 1}, {0x1c0, 7}, {0x1c8, 7}, {0x220, 7}, {0x25e0, 7}} {
		ptr := be.Uint64(h[link.at:])
		s := o.Sections[link.section]
		if ptr < s.Address || ptr-s.Address >= uint64(s.LogicalSize) {
			return nil, fmt.Errorf("ibmi save: invalid receiver link at %#x", link.at)
		}
		be.PutUint64(h[link.at:], addresses[link.section]+ptr-s.Address)
	}
	be.PutUint64(h[24:], addresses[8]+0x4000)
	be.PutUint64(h[0x58:], owner)
	be.PutUint64(h[0x68:], library)
	be.PutUint64(h[0x80:], restored)
	be.PutUint64(h[0x88:], journalSlot)
	be.PutUint16(h[0xa6:], 1)
	be.PutUint16(h[0xf0:], 1)
	be.PutUint32(h[0x100:], be.Uint32(h[0x100:])|0x18000)
	be.PutUint16(h[0x156:], 0)
	for _, off := range []int{0x138, 0x140, 0x188, 0x288, 0x308} {
		be.PutUint64(h[off:], 0)
	}
	be.PutUint64(h[0x228:], uint64(finalStream)<<16)
	be.PutUint64(h[0x248:], last)
	be.PutUint64(h[0x258:], last)
	be.PutUint64(space[24:], addresses[8]+0x4000)
	space[0x4000] |= 0x40
	be.PutUint64(space[0x4018:], journalSlot-slot+0x900)
	be.PutUint64(space[0x41d8:], receiverIndex+0xe00)
	sections[8].tags = []int{0x3010, 0x31d0}
	return sections, nil
}

// restoreJournalReceiverIndex derives QJORCVJIDX from the 64-byte subject
// directory in the saved receiver space. The offset in each index record is
// relative to that directory's header, not to the start of the segment.
func (o Object) restoreJournalReceiverIndex(index, auxiliary, library, owner, created, updated uint64) (storage.Reader, storage.Reader, error) {
	data, err := o.receiverSubjectSpace()
	if err != nil {
		return nil, nil, err
	}
	return receiverSubjectIndex(data, o.RawName, index, auxiliary, library, owner, created, updated, false)
}

func (o Object) receiverSubjectSpace() ([]byte, error) {
	if o.Type != 0x701 || o.Release != 0x4100 || (o.TargetRelease != 0x3800 && o.TargetRelease != 0x4105) || len(o.RawName) != 30 || len(o.Sections) != 9 {
		return nil, fmt.Errorf("ibmi save: expected an RS540 detached receiver")
	}
	s := o.Sections[8]
	if s.Data == nil || s.Data.Size() != 5*pageSize {
		return nil, fmt.Errorf("ibmi save: invalid receiver subject directory")
	}
	data, err := star.ReadAll(s.Data)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint16(data) != 2 || be.Uint64(data[8:]) != o.Sections[0].Address || be.Uint64(data[24:]) != s.Address+4*pageSize {
		return nil, fmt.Errorf("ibmi save: inconsistent receiver directory header")
	}
	return data, nil
}

func receiverSubjectDirectory(data, rawName []byte) ([]byte, error) {
	be := binary.BigEndian
	space := data[4*pageSize:]
	base := int(be.Uint32(space[0x20:]))
	if base < 0x20 || base > len(space)-0x100 {
		return nil, fmt.Errorf("ibmi save: invalid receiver directory position")
	}
	dir := space[base:]
	count, first, last := be.Uint32(dir), be.Uint32(dir[8:]), be.Uint32(dir[12:])
	if count == 0 || count != be.Uint32(dir[4:]) || first != 0x100 || uint64(first)+64*uint64(count) > uint64(len(dir)) || last != first+64*(count-1) {
		return nil, fmt.Errorf("ibmi save: invalid receiver subject count or extent")
	}
	subject := dir[first:]
	if !bytes.Equal(subject[10:20], rawName[:10]) || !bytes.Equal(subject[20:30], space[0x32:0x3c]) {
		return nil, fmt.Errorf("ibmi save: receiver name or library differs from first subject")
	}
	return dir[:first+64*count], nil
}

func receiverSubjectIndex(data, rawName []byte, index, auxiliary, library, owner, created, updated uint64, active bool) (storage.Reader, storage.Reader, error) {
	dir, err := receiverSubjectDirectory(data, rawName)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	count, first := be.Uint32(dir), be.Uint32(dir[8:])
	subject := dir[first:]
	name := append([]byte{0xd8, 0xd1, 0xd6, 0xd9, 0xc3, 0xe5, 0xd1, 0xc9, 0xc4, 0xe7}, subject[10:30]...)
	rows := make([][]byte, count)
	for i := range rows {
		off := first + uint32(i)*64
		s := dir[off : off+64]
		row := make([]byte, 25)
		copy(row[:10], s[:10])
		copy(row[10:18], s[48:56])
		be.PutUint32(row[20:], off)
		switch textIdentifier(s[40:47]) {
		case "JRNRCV":
			row[24] = 7
		case "FILE":
			row[24] = 0x19
		case "QDDS":
			row[24] = 0x0b
		default:
			return nil, nil, fmt.Errorf("ibmi save: unsupported receiver subject %q", textIdentifier(s[40:47]))
		}
		rows[i] = row
	}
	return ibmidasd.JournalReceiverIndex(name, rows, index, auxiliary, owner, library, created, updated, active)
}
