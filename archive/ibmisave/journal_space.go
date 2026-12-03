package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// journalSpace constructs the 0901 associated space for a journal with a
// restored receiver and its active successor. Both receiver entries keep an
// inclusive range of ten-byte subject identifiers.
func (o Object) journalSpace(attributes []byte, address, detached uint64, activeSpace star.File, activeAttached uint64) (databaseSegment, error) {
	var result databaseSegment
	if len(attributes) != 512 || activeSpace == nil || activeSpace.Size() != 5*pageSize || o.Header == nil {
		return result, fmt.Errorf("ibmi save: invalid journal attributes or active receiver space")
	}
	saved, err := o.receiverSubjectSpace()
	if err != nil {
		return result, err
	}
	active, err := star.ReadAll(activeSpace)
	if err != nil {
		return result, err
	}
	raw, err := documentName(activeReceiverName(o.Name), 10)
	if err != nil {
		return result, err
	}
	oldDir, err := receiverSubjectDirectory(saved, o.RawName)
	if err != nil {
		return result, err
	}
	newDir, err := receiverSubjectDirectory(active, raw)
	if err != nil {
		return result, err
	}
	be := binary.BigEndian
	oldBody, newBody := saved[4*pageSize:], active[4*pageSize:]
	activeAddress := be.Uint64(active[8:])
	journalLink := be.Uint64(newBody[24:])
	journal := journalLink &^ segmentOffsetMask
	used := map[uint64]bool{}
	for _, a := range []uint64{address, detached, journal, activeAddress, be.Uint64(active[24:]) &^ segmentOffsetMask} {
		if a == 0 || a&segmentOffsetMask != 0 || used[a] {
			return result, fmt.Errorf("ibmi save: invalid journal or receiver placement")
		}
		used[a] = true
	}
	if be.Uint64(active) != be.Uint64(saved) || be.Uint64(active[24:])&segmentOffsetMask != 4*pageSize ||
		activeAttached < be.Uint64(newBody[0xae:]) || journalLink != journal+0x900 || be.Uint32(newBody) != 0x80000004 || be.Uint32(newDir) < 2 ||
		!bytes.Equal(newDir[0x140:0x14a], oldDir[0x100:0x10a]) ||
		!bytes.Equal(attributes[0x40:0x54], oldDir[0x10a:0x11e]) ||
		!bytes.Equal(attributes[0x26:0x30], oldBody[0x32:0x3c]) ||
		!bytes.Equal(attributes[0x14:0x1c], oldBody[0xa6:0xae]) {
		return result, fmt.Errorf("ibmi save: journal and receiver identities do not agree")
	}
	data := make([]byte, 2*pageSize)
	be.PutUint64(data, 0x0002001003800090)
	be.PutUint64(data[8:], journal)
	be.PutUint16(data[16:], 1)
	be.PutUint64(data[24:], address+pageSize)
	body := data[pageSize:]
	body[0], body[3] = 0x88, attributes[0x31]
	be.PutUint32(body[4:], 2)
	be.PutUint32(body[8:], 1)
	be.PutUint32(body[12:], 0x60)
	copy(body[0x10:0x24], attributes[:20])
	copy(body[0x24:0x2c], newBody[0xa6:0xae])
	copy(body[0x2c:0x34], newDir[0x100:0x108])
	// Number zero belongs to the active receiver. Newly attached objects
	// take the following numbers in this journal's identifier space.
	next := uint16(1)
	for i := 0x100; i < len(newDir); i += 64 {
		if bytes.Equal(body[0x2c:0x34], newDir[i:i+8]) {
			n := be.Uint16(newDir[i+8:])
			if n == 0xffff {
				return result, fmt.Errorf("ibmi save: journal subject number exhausted")
			}
			next = max(next, n+1)
		}
	}
	be.PutUint16(body[0x34:], next)
	copy(body[0x36:0x40], attributes[0x26:0x30])
	body[0x40] = attributes[0x3f]
	copy(body[0x44:0x4c], newBody[0xa6:0xae])
	copy(body[0x4c:0x4e], attributes[0x32:0x34])
	be.PutUint32(body[0x60:], 0x1c)
	be.PutUint32(body[0x64:], 2)
	be.PutUint32(body[0x68:], 0x180)
	be.PutUint32(body[0x6c:], 0x200)
	be.PutUint16(body[0x84:], 6)
	var detachedTime [8]byte
	if _, err := star.ReadFullAt(o.Header, detachedTime[:], 0xc0); err != nil {
		return result, err
	}
	var savedAttached [8]byte
	if o.Sections[0].Data == nil {
		return result, fmt.Errorf("ibmi save: missing receiver primary")
	}
	if _, err := star.ReadFullAt(o.Sections[0].Data, savedAttached[:], 0x260); err != nil {
		return result, err
	}
	for i, dir := range [][]byte{oldDir, newDir} {
		entry := body[0x1e0+128*i:][:128]
		src, addr, attached := oldBody, detached, be.Uint64(savedAttached[:])
		if i == 0 {
			entry[0], entry[2] = 0x28, 0xd7
			stamp, err := memberDate(be.Uint64(detachedTime[:]))
			if err != nil {
				return result, err
			}
			copy(entry[47:60], stamp)
			var size uint32
			for _, section := range o.Sections {
				size += section.LogicalSize / 1024
			}
			be.PutUint32(entry[60:], size)
		} else {
			src, addr, attached = newBody, activeAddress, activeAttached
			entry[0], entry[2] = 0x68, 0xc1
		}
		copy(entry[3:14], src[4:15])
		copy(entry[14:34], dir[0x10a:0x11e])
		stamp, err := memberDate(attached)
		if err != nil {
			return result, err
		}
		copy(entry[34:47], stamp)
		be.PutUint64(entry[72:], addr+0x700)
		low, high := dir[0x100:0x10a], dir[0x100:0x10a]
		for off := 0x140; off < len(dir); off += 64 {
			id := dir[off : off+10]
			if bytes.Compare(id, low) < 0 {
				low = id
			}
			if bytes.Compare(id, high) > 0 {
				high = id
			}
		}
		copy(entry[80:90], high)
		copy(entry[90:100], low)
		copy(entry[100:108], src[0xa6:0xae])
		if i == 0 || bytes.Compare(high, body[0x70:0x7a]) > 0 {
			copy(body[0x70:0x7a], high)
		}
		if i == 0 || bytes.Compare(low, body[0x7a:0x84]) < 0 {
			copy(body[0x7a:0x84], low)
		}
	}
	return databaseSegment{address: address, data: data, tags: []int{0x220, 0x2a0}}, nil
}
