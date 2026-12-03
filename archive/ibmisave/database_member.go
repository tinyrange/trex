package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// RestoreMemberData restores the fixed record section of an RS540 physical member.
func (o Object) RestoreMemberData(primary uint64) (storage.Reader, error) {
	return o.RestoreMemberSection(1, primary)
}

// RestoreMemberSection restores a record section or its associated 0013 or
// 0010 section. Each carries the owning 0b90 primary in its first 16 bytes.
// The primary extent table describes the full allocation, including spare
// pages after the stored data. The single-page 0010 has a direct binding.
func (o Object) RestoreMemberSection(section int, primary uint64) (storage.Reader, error) {
	if o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) ||
		o.Type != 0x0b90 || (len(o.Sections) > 4 && len(o.Sections) != 6) || section < 1 || section >= len(o.Sections) || primary == 0 || primary&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid RS540 database member placement")
	}
	p, s := o.Sections[0], o.Sections[section]
	if p.Data == nil || s.Data == nil || p.Address == 0 || s.Address == 0 || p.Address == s.Address ||
		(p.Address|s.Address)&segmentOffsetMask != 0 || (p.LogicalSize != pageSize && p.LogicalSize != 2*pageSize) ||
		p.Data.Size() != int64(p.LogicalSize) {
		return nil, fmt.Errorf("ibmi save: invalid member section layout")
	}
	stored, capacity := s.Data.Size(), int64(s.LogicalSize)
	if stored < pageSize || stored > capacity || capacity > 1<<24 || (stored|capacity)%pageSize != 0 {
		return nil, fmt.Errorf("ibmi save: invalid member data allocation")
	}
	var head [0x120]byte
	if _, err := starfile.ReadFullAt(p.Data, head[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	table := be.Uint64(head[0x118:]) - p.Address
	if be.Uint16(head[:]) != 1 || be.Uint16(head[34:]) != o.Type || !bytes.Equal(o.RawName, head[36:66]) ||
		be.Uint64(head[8:]) != p.Address || table > uint64(p.LogicalSize)-8 || table%8 != 0 {
		return nil, fmt.Errorf("ibmi save: invalid member primary or extent table")
	}
	role := uint16(3)
	binding := s.Address + uint64(capacity) - 1
	signature := uint32(0x03b400a4)
	var sectionRole [2]byte
	if _, err := starfile.ReadFullAt(s.Data, sectionRole[:], 0); err != nil {
		return nil, err
	}
	if be.Uint16(sectionRole[:]) == 0x2b && section == len(o.Sections)-1 {
		role, table, binding = 0x2b, 0x370, s.Address
	} else if len(o.Sections) == 6 && section >= 3 && section <= 4 && (be.Uint16(sectionRole[:]) == 0x14 && section == 3 || be.Uint16(sectionRole[:]) == 0x15 && section == 4) {
		role, table, binding = 0x14, 0x298, s.Address
		if section == 4 {
			role, table, binding = 0x15, 0x2a0, s.Address+0x200
		}
	} else if len(o.Sections) == 6 && section >= 4 {
		signature = 0x039400a4
		role, table, binding = 0x14, 0x298, s.Address
		if section == 5 {
			role, table, binding = 0x15, 0x2a0, s.Address+0x200
		}
	} else if section > 1 {
		if section == min(len(o.Sections)-1, 3) {
			role, table, binding = 0x10, 0x3c8, s.Address
			if capacity != pageSize {
				return nil, fmt.Errorf("ibmi save: invalid 0010 member section capacity")
			}
		} else {
			role, table = 0x13, table+16
		}
	}
	if table > uint64(p.LogicalSize)-8 {
		return nil, fmt.Errorf("ibmi save: member section %d extent lies outside primary", section)
	}
	var link [8]byte
	if _, err := starfile.ReadFullAt(p.Data, link[:], int64(table)); err != nil {
		return nil, err
	}
	var header [16]byte
	if _, err := starfile.ReadFullAt(s.Data, header[:], 0); err != nil {
		return nil, err
	}
	if be.Uint64(link[:]) != binding || be.Uint16(header[:]) != role ||
		int64(be.Uint16(header[2:]))*512 != capacity || be.Uint32(header[4:]) != signature || be.Uint64(header[8:]) != p.Address {
		return nil, fmt.Errorf("ibmi save: inconsistent member section %d extent", section)
	}
	be.PutUint64(header[8:], primary)
	return storage.Compose(storage.Range{Source: bytes.NewReader(header[:]), Length: 16},
		storage.Range{Source: s.Data, Offset: 16, Length: stored - 16},
		storage.Range{Source: unixfs.Zero(capacity - stored), Length: capacity - stored})
}

// MemberPlacement names the four permanent segments of an unkeyed physical file member.
type MemberPlacement struct {
	Descriptor, Space, Storage, Data uint64
}

type restoredMember struct {
	name, descriptor, space, storage []byte
	data, allocation                 storage.Reader
	storedPages                      int
	spaceTags                        []int
}

// The 0b90 primary holds a 32-byte field-table header at 0x400,
// followed by one 32-byte descriptor per field and the aligned record.
func recordTemplateOffset(fields int) int { return 0x420 + fields*32 }

func (o Object) placedRecordStorage(p MemberPlacement, stride, fields int, owner, updated uint64, userLibrary bool) ([]byte, storage.Reader, error) {
	records, err := o.RestoreMemberData(p.Storage)
	if err != nil {
		return nil, nil, err
	}
	h, err := starfile.ReadAll(o.Sections[0].Data)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	base := o.Sections[0].Address
	template := recordTemplateOffset(fields)
	extents := template + ((stride + 15) &^ 15)
	if stride < 1 || extents < template || extents > len(h)-8 {
		return nil, nil, fmt.Errorf("ibmi save: invalid member record stride or extent table")
	}
	// SQL defaults can contain a saved record projection and its constants
	// after the aligned template. RestoreMemberData has already checked
	// that the following extent describes the accompanying record section.
	if be.Uint64(h[0x2b8:]) != 0 {
		method := be.Uint64(h[0x2b8:]) - base
		constants := be.Uint64(h[0x2c0:]) - base
		table := be.Uint64(h[0x118:]) - base
		// Some SQL members start their default projection on a doubleword
		// boundary. The following extent table is still quadword aligned.
		doubleword := template + ((stride + 7) &^ 7)
		if (method != uint64(extents) && method != uint64(doubleword)) || constants <= method || constants >= table || table > uint64(len(h)-8) || table%16 != 0 {
			return nil, nil, fmt.Errorf("ibmi save: invalid member default projection")
		}
		be.PutUint64(h[0x2b8:], p.Storage+method)
		be.PutUint64(h[0x2c0:], p.Storage+constants)
		extents = int(table)
	}
	if be.Uint32(h[4:]) != 0x03940034 || be.Uint64(h[0x68:]) != 0 ||
		be.Uint64(h[0x180:]) != base+0x400 || be.Uint64(h[0x110:]) != base+uint64(template) ||
		int(be.Uint16(h[0x400:])) != fields || be.Uint64(h[0x118:]) != base+uint64(extents) {
		return nil, nil, fmt.Errorf("ibmi save: unsupported member record primary")
	}
	for _, off := range []int{8, 0x70, 0x110, 0x118, 0x180, 0x1e0, 0x250} {
		delta := be.Uint64(h[off:]) - base
		if delta > uint64(len(h)) || delta == uint64(len(h)) && off != 0x1e0 {
			return nil, nil, fmt.Errorf("ibmi save: member pointer outside primary at %#x", off)
		}
		be.PutUint64(h[off:], p.Storage+delta)
	}
	be.PutUint64(h[extents:], p.Data+uint64(records.Size())-1)
	be.PutUint64(h[0x58:], owner)
	be.PutUint64(h[0x80:], updated)
	be.PutUint16(h[0xa6:], 0)
	if userLibrary {
		h[0xc9] |= 1
	}
	clear(h[0xce:0xe0])
	be.PutUint64(h[0xe0:], p.Descriptor)
	be.PutUint16(h[0xf0:], 1)
	// The disk-only DSPPFM control reads a source member with a cold
	// control slot. Retaining the previous installation's slot is unnecessary.
	clear(h[0x100:0x104])
	be.PutUint64(h[0x160:], 1)
	clear(h[0x3c0:0x3c8])
	return h, records, nil
}

func (o Object) recordStorage(p MemberPlacement, stride, fields int, owner, updated uint64, userLibrary bool) ([]byte, storage.Reader, error) {
	h, records, err := o.placedRecordStorage(p, stride, fields, owner, updated, userLibrary)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	be.PutUint64(h[0x1f0:], be.Uint64(h[0x1f0:])|0x8000008000000000)
	for i := 0x394; i < 0x3b2; i++ {
		h[i] = 0x40
	}
	return h, records, nil
}

// A field's byte offset excludes the status byte in each stored record.
type memberKeyField struct {
	offset, width, number int
	integerCode           byte // 0402 key field code: 4 (binary), 6 (zoned), or 7 (packed)
	descending            bool
	rawBytes              bool // compare stored bytes without character or numeric conversion
	graphic               bool // fixed two-byte characters with CCSID 13488
}

// initMemberDescriptor writes the common MI header and unkeyed database
// member controls. Method and field-table offsets are relative to the primary.
func initMemberDescriptor(h, name []byte, p MemberPlacement, width, fields, first, second, end int, public uint16, file, owner, library, created, updated uint64, user bool) {
	be := binary.BigEndian
	be.PutUint64(h, 0x0001000003980034)
	be.PutUint16(h[2:], uint16(len(h)/512))
	be.PutUint64(h[8:], p.Descriptor)
	be.PutUint16(h[16:], 1)
	be.PutUint64(h[24:], p.Space+pageSize)
	be.PutUint32(h[32:], 0x81000d50)
	copy(h[36:66], name)
	be.PutUint16(h[0x42:], 0x8000)
	be.PutUint32(h[0x44:], pageSize)
	be.PutUint32(h[0x48:], uint32(len(h)/512)+16)
	// The member descriptor uses *CHANGE for both *USE and *CHANGE files.
	// Preserve an explicitly excluded public in both primaries.
	if public == 0x3810 {
		public = 0x3f10
	}
	be.PutUint16(h[0x4c:], public)
	h[0x4e] = 0x55
	be.PutUint64(h[0x50:], created)
	be.PutUint64(h[0x58:], owner)
	be.PutUint64(h[0x68:], library)
	be.PutUint64(h[0x70:], p.Descriptor)
	be.PutUint64(h[0x78:], 0x0002000003000000)
	be.PutUint64(h[0x80:], updated)
	be.PutUint64(h[0xa0:], 0x0000ff1c00000001)
	h[0xc8] = 0xe0
	if user {
		h[0xc9] = 1
	}
	be.PutUint64(h[0xe0:], file)
	be.PutUint16(h[0xf0:], 1)
	be.PutUint64(h[0x108:], p.Descriptor)
	be.PutUint64(h[0x110:], 0x520400000000eb00)
	be.PutUint64(h[0x118:], 0x0001008000000006)
	be.PutUint64(h[0x120:], p.Descriptor+0x600)
	be.PutUint64(h[0x128:], 0x0000003940000000)
	h[0x138] = 0x55
	be.PutUint64(h[0x148:], p.Descriptor+uint64(end)+16)
	be.PutUint32(h[0x150:], uint32(first))
	be.PutUint32(h[0x154:], 0x850)
	be.PutUint64(h[0x160:], p.Descriptor+uint64(end))
	be.PutUint64(h[0x188:], p.Descriptor+0x780)
	copy(h[0x1d4:], h[0x110:0x114])
	copy(h[0x218:], h[0x128:0x130])
	h[0x2ac], h[0x41c] = 8, 0xfb
	be.PutUint16(h[0x318:], uint16(fields))
	be.PutUint64(h[0x600:], p.Storage)
	be.PutUint64(h[0x608:], 0x0000c18002100000)
	be.PutUint64(h[0x610:], uint64(width))
	be.PutUint64(h[0x618:], uint64(width+1))
	be.PutUint64(h[0x628:], p.Descriptor+uint64(first))
	be.PutUint64(h[0x630:], p.Descriptor+uint64(second))
	be.PutUint64(h[0x6b8:], uint64(width))
	be.PutUint64(h[0x6c8:], p.Storage+0x400)
	be.PutUint64(h[0x6d0:], p.Storage+uint64(recordTemplateOffset(fields)))
	be.PutUint64(h[0x700:], uint64(fields))
	be.PutUint64(h[0x788:], p.Descriptor+0x840)
}

// Signed binary key segments require numeric key handling in the open control.
// The compact transfer form is used for one or two packed columns.
func memberKeyFlags(flags uint64, keys []memberKeyField) uint64 {
	if len(keys) > 2 {
		flags &^= 0x20000000
	}
	for _, key := range keys {
		if key.integerCode == 4 {
			return flags | 0x200000000
		}
	}
	return flags
}

// A nonzero external-table length requests a compiled, 32-byte description
// of each field at the end of the open member descriptor.
func memberExternalFields(descriptor []byte, address uint64, primary, desc, schema []byte, fields int) ([]byte, error) {
	be := binary.BigEndian
	if length := int(be.Uint32(desc[len(desc)-0x59:])); length != 0 {
		if length != 8+32*fields {
			return nil, fmt.Errorf("ibmi save: invalid external member field table length")
		}
		table := int(be.Uint64(descriptor[0x160:]) - address)
		end := (table + length + 15) &^ 15
		if end > len(descriptor) {
			descriptor = append(descriptor, make([]byte, ((end+pageSize-1)&^(pageSize-1))-len(descriptor))...)
			be.PutUint16(descriptor[2:], uint16(len(descriptor)/512))
			be.PutUint32(descriptor[0x48:], uint32(len(descriptor)/512)+16)
		}
		projection := descriptor[table : table+length]
		initExternalFields(projection, fields, be.Uint16(schema[44:]))
		pos := 127
		for j := range fields {
			field := schema[pos:]
			writeExternalField(projection[8+32*j:], j+1, field, primary[0x420+32*j:])
			pos += int(be.Uint16(field))
		}
		be.PutUint32(descriptor[0x11c:], uint32(length))
		be.PutUint64(descriptor[0x148:], address+uint64(end))
		descriptor[0x60a] &^= 0x80
	}
	return descriptor, nil
}

func memberDate(tod uint64) ([]byte, error) {
	const epoch uint64 = 0x4a2fec4c82000000
	t := time.UnixMicro(int64(tod>>12) - int64(epoch>>12)).UTC()
	century := t.Year()/100 - 19
	if century < 0 || century > 9 {
		return nil, fmt.Errorf("ibmi save: member date is outside CYYMMDD range")
	}
	out := []byte(fmt.Sprintf("%d%02d%02d%02d%02d%02d%02d", century, t.Year()%100, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second()))
	for i, c := range out {
		out[i] = 0xf0 + c - '0'
	}
	return out, nil
}
