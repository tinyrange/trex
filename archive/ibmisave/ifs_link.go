package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
)

// IFSLinkPlacement binds a single-link stream to a slot in its containing
// RS540 directory. Filesystem and FileNumber are the destination file ID.
type IFSLinkPlacement struct {
	Stream, Slot, Filesystem uint64
	FileNumber               uint32
	Restored, Created        uint64
}

// RestoreLink encodes a 0x130-byte directory link for an inline short name.
// Timestamps on the file remain distinct from the creation of its new link.
func (e IFSEntry) RestoreLink(p IFSLinkPlacement) ([]byte, error) {
	if e.header == nil || e.Data == nil || p.Stream == 0 || p.Stream&segmentOffsetMask != 0 || p.Slot&^segmentOffsetMask == 0 ||
		p.Slot&15 != 0 || p.Slot&segmentOffsetMask < 0xd0 || p.Slot&^segmentOffsetMask == p.Stream || p.Filesystem == 0 || p.FileNumber == 0 {
		return nil, fmt.Errorf("ibmi save: invalid stream link placement")
	}
	c := e.catalog
	ln, err := c.at(e.link, 50)
	if err != nil {
		return nil, err
	}
	nameOffset := ifsOffset(ln[10:])
	name, err := c.at(nameOffset, 9)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	length := be.Uint32(name[5:])
	if length == 0 || length > 64 || length%2 != 0 {
		return nil, fmt.Errorf("ibmi save: stream link requires an inline UTF-16 name")
	}
	raw, err := c.at(nameOffset+9, uint64(length))
	if err != nil {
		return nil, err
	}
	attr, err := c.at(ifsOffset(ln[30:]), 65)
	if err != nil {
		return nil, err
	}
	security, err := c.at(ifsOffset(ln[15:]), 66)
	if err != nil {
		return nil, err
	}
	stat, err := c.at(ifsOffset(ln[20:]), 0x98)
	if err != nil {
		return nil, err
	}
	ccsid := be.Uint16(attr[63:])
	streamCCSID := be.Uint32(stat[0x8c:])
	// Version 4 may leave the inline CCSID unset for a tagged stream.
	validCCSID := ccsid == 1200 || (be.Uint32(stat) == 4 && streamCCSID != 0 && (ccsid == 0 || uint32(ccsid) == streamCCSID))
	if be.Uint32(security) != 1 || !supportedIFSStat(stat) || be.Uint16(attr[38:]) != 0x1e01 ||
		be.Uint32(stat[0x64:]) != 1 || be.Uint32(stat[0x40:])&0xf000 != 0x8000 || be.Uint32(stat[0x40:]) != be.Uint32(attr[16:]) ||
		!validCCSID ||
		be.Uint64(stat[0x58:]) != uint64(e.Data.Size()) {
		return nil, fmt.Errorf("ibmi save: inconsistent single-link stream attributes for %s", e.Path)
	}
	row := make([]byte, 0x130)
	be.PutUint64(row, p.Stream)
	copy(row[8:], raw)
	be.PutUint16(row[0x4e:], 0x1e01)
	be.PutUint32(row[0x50:], length)
	be.PutUint32(row[0x54:], 1200) // the saved link name is UTF-16
	copy(row[0x58:], name[3:5])    // directory order is country, then language
	copy(row[0x5a:], name[:3])
	be.PutUint64(row[0x60:], p.Restored)
	if _, err := star.ReadFullAt(e.header, row[0x68:0x70], 0x50); err != nil {
		return nil, err
	}
	for i, off := range []int{0x30, 0x28} { // modification and access times
		tod, err := ifsStatTOD(stat[off:])
		if err != nil {
			return nil, err
		}
		be.PutUint64(row[0x70+i*8:], tod)
	}
	copy(row[0x80:], stat[0x58:0x60])
	row[0x88] = 0x10
	copy(row[0x9c:], stat[0x40:0x44])
	copy(row[0xa0:], security[0x38:0x42])
	be.PutUint64(row[0xaa:], p.Created)
	row[0xc0] = 1
	copy(row[0xcc:], stat[0x8c:0x90]) // stream CCSID
	copy(row[0xd0:], stat[0x70:0x78]) // allocated bytes
	be.PutUint32(row[0xe0:], p.FileNumber)
	be.PutUint64(row[0xe4:], p.Filesystem)
	copy(row[0xf4:], stat[0x64:0x68])
	be.PutUint32(row[0xf8:], be.Uint32(security[0x2c:])&^0x8000)
	copy(row[0x104:], attr[20:30]) // owner profile
	be.PutUint64(row[0x118:], p.Slot)
	be.PutUint64(row[0x120:], p.Slot)
	copy(row[0x12c:], stat[0x60:0x64])
	return row, nil
}

// IFSStreamBindings are installed object references and the start of this
// archive restore. A cold stream can have zero VNode and Message addresses.
// Its qualifier still carries the directory-lookup bit in byte 0xd3.
type IFSStreamBindings struct {
	Owner, VNodeGeneration, VNode, Message, RestoreStarted uint64
}

// RestoreStream binds the saved 1e01 primary to its installed directory
// record. The remaining resident pages are views of the original save section,
// including the bytes after end-of-file in its final allocation.
func (e IFSEntry) RestoreStream(link []byte, s IFSStreamBindings) (storage.Reader, error) {
	if len(link) != 0x130 || s.Owner == 0 || s.Owner&segmentOffsetMask != 0 || s.VNode&15 != 0 ||
		s.VNodeGeneration&(0x20<<32) == 0 || s.Message&0x3ff != 0 {
		return nil, fmt.Errorf("ibmi save: invalid installed IFS stream bindings")
	}
	be := binary.BigEndian
	p := IFSLinkPlacement{Stream: be.Uint64(link), Slot: be.Uint64(link[0x118:]), Filesystem: be.Uint64(link[0xe4:]), FileNumber: be.Uint32(link[0xe0:]),
		Restored: be.Uint64(link[0x60:]), Created: be.Uint64(link[0xaa:])}
	want, err := e.RestoreLink(p)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, link) {
		return nil, fmt.Errorf("ibmi save: directory entry belongs to a different stream")
	}
	h := make([]byte, pageSize)
	if _, err = star.ReadFullAt(e.header, h, 0); err != nil {
		return nil, err
	}
	size := e.header.Size()
	saved := be.Uint64(h[8:])
	qualifier, space, kind, pageFlags := be.Uint32(h[4:]), be.Uint64(h[0x18:]), be.Uint32(h[32:]), be.Uint32(h[0x2e0:])
	inlineSave := qualifier == 0x03908000 && space == 0xff000000 && kind == 0x80001e01 && pageFlags == 0x40
	productSave := qualifier == 0x039000b4 && space == 0x80200000ff000000 && kind == 0x81001e01 && pageFlags == 0x100
	if saved == 0 || saved&segmentOffsetMask != 0 || be.Uint16(h) != 1 || !(inlineSave || productSave) ||
		int64(be.Uint16(h[2:]))*512 != size || size%pageSize != 0 ||
		be.Uint64(h[0x70:]) != saved || be.Uint64(h[0x400:]) != saved ||
		be.Uint64(h[0x298:]) != uint64(e.Data.Size()) {
		return nil, fmt.Errorf("ibmi save: incompatible RS540 saved stream primary")
	}
	be.PutUint32(h[4:], 0x039000b4)
	be.PutUint64(h[8:], p.Stream)
	be.PutUint64(h[0x18:], 0x80200000ff000000)
	be.PutUint16(h[0x20:], 0x8100)
	be.PutUint32(h[0x3a:], uint32(p.Filesystem>>32))
	be.PutUint64(h[0x58:], s.Owner)
	be.PutUint64(h[0x70:], p.Stream)
	be.PutUint64(h[0x80:], p.Restored)
	be.PutUint16(h[0xa6:], 1)
	be.PutUint64(h[0xd0:], s.VNodeGeneration)
	be.PutUint64(h[0xd8:], s.VNode)
	be.PutUint64(h[0xe8:], p.Slot)
	be.PutUint16(h[0xf0:], 1)
	be.PutUint32(h[0x2e0:], 0x100)
	be.PutUint64(h[0x330:], s.Message)
	copy(h[0x338:0x340], e.catalog[4:12])
	be.PutUint64(h[0x378:], s.RestoreStarted)
	be.PutUint64(h[0x400:], p.Stream)
	return storage.Compose(storage.Range{Source: bytes.NewReader(h), Length: pageSize},
		storage.Range{Source: e.header, Offset: pageSize, Length: size - pageSize})
}
