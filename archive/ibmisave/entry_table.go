package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// EntryProgram binds the saved primary of a QSYS program to its installed
// segment. The program byte at +105a is part of its system pointer.
type EntryProgram struct {
	Address uint64
	Primary storage.Reader
}

// SystemEntryTable constructs the RS540 QINSEPT space from the QLINMTBL
// name list. Tags contains 32 bytes per logical page, including page zero.
func (o Object) SystemEntryTable(programs map[string]EntryProgram, address, library, owner, created, updated uint64) (data, tags []byte, err error) {
	if o.Release != 0x4100 || o.TargetRelease != 0x4105 || o.Name != "QLINMTBL" || o.Type != 0x19f9 || len(o.Sections) != 1 {
		return nil, nil, fmt.Errorf("ibmi save: expected an RS540 QLINMTBL space")
	}
	if address == 0 || library == 0 || owner == 0 || (address|library|owner)&segmentOffsetMask != 0 || address == library || address == owner || library == owner {
		return nil, nil, fmt.Errorf("ibmi save: invalid system entry table placement")
	}
	s := o.Sections[0]
	var hdr [80]byte
	if s.Data == nil || s.Data.Size() != int64(s.LogicalSize) || s.LogicalSize < pageSize+21 || s.LogicalSize > 1<<24 {
		return nil, nil, fmt.Errorf("ibmi save: invalid QLINMTBL size")
	}
	if _, err := starfile.ReadFullAt(s.Data, hdr[:], 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	size := be.Uint32(hdr[68:])
	if be.Uint16(hdr[34:]) != o.Type || be.Uint64(hdr[24:]) != s.Address+pageSize || size > s.LogicalSize-pageSize || size < 21 {
		return nil, nil, fmt.Errorf("ibmi save: malformed QLINMTBL space header")
	}
	names := make([]byte, size)
	if _, err := starfile.ReadFullAt(s.Data, names, pageSize); err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(names[:10], []byte{0xd8, 0xe2, 0xe8, 0xe2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}) {
		return nil, nil, fmt.Errorf("ibmi save: expected the QSYS entry-point list")
	}
	names = bytes.TrimRight(names[10:], "\x00")
	if len(names) == 0 || len(names)%11 != 0 || len(names)/11 > 65535 {
		return nil, nil, fmt.Errorf("ibmi save: malformed QLINMTBL entry array")
	}
	const perPage = pageSize / 16
	slots := len(names) / 11
	pages := 1 + (slots+perPage-1)/perPage
	data = make([]byte, pages*pageSize)
	tags = make([]byte, pages*32)
	be.PutUint16(data, 1)
	be.PutUint16(data[2:], uint16(pages*8))
	be.PutUint32(data[4:], 0x038200b3)
	be.PutUint64(data[8:], address)
	be.PutUint64(data[16:], 0x0001030000000000)
	be.PutUint64(data[24:], address+pageSize)
	be.PutUint32(data[32:], 0x800019c3)
	copy(data[36:66], bytes.Repeat([]byte{0x40}, 30))
	copy(data[36:], []byte{0xd8, 0xc9, 0xd5, 0xe2, 0xc5, 0xd7, 0xe3}) // QINSEPT
	be.PutUint16(data[66:], 0x1000)
	be.PutUint32(data[68:], uint32((pages-1)*pageSize))
	be.PutUint32(data[72:], uint32(pages*8))
	be.PutUint32(data[76:], 0x3f100301)
	be.PutUint64(data[80:], created)
	be.PutUint64(data[88:], owner)
	be.PutUint64(data[0x68:], library)
	be.PutUint64(data[0x70:], address)
	be.PutUint64(data[0x78:], 0x0002000004000000)
	be.PutUint64(data[0x80:], updated)
	be.PutUint64(data[0xa0:], 0x0000ff1c00000001)
	be.PutUint64(data[0xc8:], 0xe000000004040000)
	be.PutUint16(data[0xf0:], 1)

	for i := 0; i < slots; i++ {
		row := names[i*11 : (i+1)*11]
		name := identifier(row[:10])
		mode := row[10]
		if mode != 0x40 && mode != 0xf1 {
			return nil, nil, fmt.Errorf("ibmi save: unsupported QLINMTBL mode %02x at slot %d", mode, i)
		}
		if name == "RESERVED" && mode == 0x40 {
			continue
		}
		p, ok := programs[name]
		if !ok || p.Primary == nil || p.Address == 0 || p.Address&segmentOffsetMask != 0 {
			return nil, nil, fmt.Errorf("ibmi save: unresolved QLINMTBL program %s at slot %d", name, i)
		}
		var header [66]byte
		if _, err := starfile.ReadFullAt(p.Primary, header[:], 0); err != nil {
			return nil, nil, err
		}
		if be.Uint16(header[34:]) != 0x0201 || identifier(header[36:]) != name {
			return nil, nil, fmt.Errorf("ibmi save: QLINMTBL slot %d requires program %s", i, name)
		}
		var attr [1]byte
		if _, err := starfile.ReadFullAt(p.Primary, attr[:], 0x105a); err != nil {
			return nil, nil, err
		}
		hi := uint64(attr[0]) << 48
		ptr := p.Address + 0x200
		if mode == 0x40 {
			hi |= 1 << 47
			ptr |= 0x3f
		}
		off := pageSize + i*16
		be.PutUint64(data[off:], hi)
		be.PutUint64(data[off+8:], ptr)
		tags[off/128] |= 0x80 >> (i % 8)
	}
	return data, tags, nil
}
