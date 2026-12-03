package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

type keyedMemberFormat struct {
	desc, schema      []byte
	width, fields     int
	keys, columns     []memberKeyField
	public            uint16
	terminalTimestamp bool // SQL fixed record ends in a ten-byte stored timestamp
}

// Packed columns store scale and precision in the two bytes of the width word.
func packedStorageWidth(word uint16) int {
	precision, scale := int(byte(word)), int(word>>8)
	if precision == 0 || precision > 63 || scale > precision {
		return 0
	}
	return precision/2 + 1
}

// Decode fixed-width fields and their key segments (if present).
func (f DatabaseFile) fixedMemberFormat(member int, linked bool) (*keyedMemberFormat, error) {
	if member < 0 || member >= len(f.Members) {
		return nil, fmt.Errorf("ibmi save: invalid database member number")
	}
	m := f.Members[member]
	if m.storage == nil || len(m.storage.Sections) != 2 && !(linked && len(m.storage.Sections) == 3) ||
		len(f.Formats) != 1 || f.Description == nil || m.Attributes == nil {
		return nil, nil
	}
	r := m.storage.Sections[0].Data
	primarySize := m.storage.Sections[0].LogicalSize
	if primarySize != pageSize && !(linked && primarySize == 2*pageSize) {
		return nil, nil
	}
	if r == nil || r.Size() != int64(primarySize) || f.Formats[0].Data == nil || f.Formats[0].Data.Size() > 1<<24 || f.Description.Size() > 1<<20 {
		return nil, fmt.Errorf("ibmi save: invalid keyed member record or format")
	}
	desc, err := starfile.ReadAll(f.Description)
	if err != nil {
		return nil, err
	}
	if len(desc) < 0x420 {
		return nil, nil
	}
	be := binary.BigEndian
	kind := be.Uint16(desc) &^ 0x82
	keys := int(be.Uint16(desc[8:]))
	translated := hasKeyTranslation(desc, keys)
	if len(desc) != 0x420+keys*16 && !translated {
		return nil, nil
	}
	if keys == 0 {
		if !linked || kind != 0xc068 || m.Attributes.Size() != 194 {
			return nil, nil
		}
	} else if (kind != 0xc268 && kind != 0xc228 && kind != 0xc220) || be.Uint32(desc[0x154:]) != 0x360 || m.Attributes.Size() != 218 {
		return nil, nil
	}
	schema, err := starfile.ReadAll(f.Formats[0].Data)
	if err != nil {
		return nil, err
	}
	if len(schema) < 127 {
		return nil, fmt.Errorf("ibmi save: short keyed member format")
	}
	count := int(be.Uint16(schema[125:]))
	if count == 0 || recordTemplateOffset(count) >= int(primarySize) {
		return nil, nil
	}
	fields := make([]memberKeyField, count)
	unindexedField := make([]bool, count)
	storedWidths := make([]uint16, count)
	width, at := 0, 127
	hasPacked := false
	terminalTimestamp := false
	for i := range fields {
		if at+40 > len(schema) {
			return nil, fmt.Errorf("ibmi save: short keyed member field")
		}
		field := schema[at:]
		n := int(be.Uint16(field))
		if n < 40 || n > len(field) {
			return nil, fmt.Errorf("ibmi save: invalid keyed member field length")
		}
		typ := be.Uint16(field[22:])
		stamp := typ == 0xd && !linked && m.indexOmitted && keys > 0 && i == count-1 && i > 0 &&
			be.Uint16(schema[44:]) == 0x41b2 && be.Uint16(field[29:]) == 26
		binaryInteger := typ == 0 && (be.Uint16(field[29:]) == 2 || be.Uint16(field[29:]) == 4)
		// Fixed zoned decimals outside the key transfer as part of the
		// contiguous record. Only the four-byte indexed form has a
		// supported numeric key descriptor.
		zoned := typ == 2
		indexedZoned := zoned && linked && be.Uint16(field[29:]) == 4
		unindexedField[i] = typ == 1 && (be.Uint16(field[29:]) == 4 || be.Uint16(field[29:]) == 8) || zoned && !indexedZoned
		// Packed decimal storage encodes scale and precision in the width word.
		// The key descriptor uses the actual number of bytes in the record.
		storedWidths[i] = be.Uint16(field[29:])
		if typ == 3 {
			precision, scale := be.Uint16(field[31:]), be.Uint16(field[33:])
			if precision == 0 || precision > 63 || scale > precision || storedWidths[i] != precision/2+1 {
				return nil, nil
			}
			hasPacked = true
			storedWidths[i] = scale<<8 | precision
		}
		fixedGraphic := typ == 5 && n >= 81 && be.Uint16(field[79:]) == 13488 && uint32(be.Uint16(field[29:])) == 2*uint32(be.Uint16(field[31:]))
		fixed := typ == 3 || typ == 4 || fixedGraphic || binaryInteger || unindexedField[i] || indexedZoned || linked && (typ == 0 || typ == 6 && field[35] == 0xd6)
		if (!fixed && !stamp) || field[39]&0x80 != 0 {
			return nil, nil
		}
		if stamp {
			terminalTimestamp = true
			unindexedField[i] = true
			storedWidths[i] = 10
		}
		size := int(be.Uint16(field[29:]))
		if size == 0 || (linked || binaryInteger || zoned || fixedGraphic) && (int(be.Uint16(field[25:])) != width || int(be.Uint16(field[27:])) != width) {
			return nil, nil
		}
		fields[i] = memberKeyField{width: size, offset: width, number: i + 1, graphic: fixedGraphic}
		if indexedZoned || binaryInteger || typ == 3 {
			fields[i].integerCode = byte(4 + typ)
		}
		width += size
		at += n
	}
	if width != int(be.Uint16(desc[0x140:])) || recordTemplateOffset(count)+((width+16)&^15)+8 > int(primarySize) {
		return nil, nil
	}
	keyFields := make([]memberKeyField, keys)
	for i := range keys {
		key := desc[0x360+16*i:]
		n := int(be.Uint16(key[11:]))
		if n == 0 || n > count {
			return nil, fmt.Errorf("ibmi save: keyed member field number outside format")
		}
		var flags byte
		if kind == 0xc220 && fields[n-1].integerCode == 0 {
			flags = 1
		}
		if fields[n-1].integerCode == 6 || fields[n-1].integerCode == 7 || fields[n-1].integerCode == 4 && key[13]&^0x80 == 0x40 {
			flags = 0x40
		}
		if translated && key[13]&^0x80 == 8 && fields[n-1].integerCode == 0 {
			flags = 8
		}
		if unindexedField[n-1] || key[10] != 0 || key[13]&^0x80 != flags || be.Uint16(key[14:]) != 0 {
			return nil, nil
		}
		keyFields[i] = fields[n-1]
		keyFields[i].descending = key[13]&0x80 != 0
	}
	var h [0xe8]byte
	if _, err := starfile.ReadFullAt(r, h[:], 0); err != nil {
		return nil, err
	}
	if be.Uint16(h[34:]) != 0xb90 || !bytes.Equal(h[36:66], m.storage.RawName) || be.Uint64(h[0xe0:]) != m.Descriptor {
		return nil, fmt.Errorf("ibmi save: inconsistent keyed record storage")
	}
	if linked || hasPacked || terminalTimestamp {
		// A single byte of record flags precedes the contiguous fields.
		layout := make([]byte, 0x20+32*count)
		if _, err := starfile.ReadFullAt(r, layout, 0x400); err != nil {
			return nil, err
		}
		if int(be.Uint16(layout)) != count || be.Uint64(desc[0x118:]) != 0 && be.Uint64(desc[0x118:])&segmentOffsetMask != 0x1900 {
			return nil, nil
		}
		for i, field := range fields {
			row := layout[0x20+32*i:]
			var flags uint64
			if field.graphic {
				flags = 0x0020000000000000
			}
			if be.Uint16(row[2:]) != storedWidths[i] || int(be.Uint16(row[6:])) != field.offset+1 || be.Uint64(row[8:]) != flags {
				return nil, nil
			}
			if terminalTimestamp && (i == count-1 && be.Uint16(row) != 0xd || i < count-1 && be.Uint16(row) != 0 && !field.graphic) {
				return nil, nil
			}
		}
	}
	return &keyedMemberFormat{desc: desc, schema: schema, width: width, fields: count, keys: keyFields, columns: fields, public: be.Uint16(h[0x4c:]), terminalTimestamp: terminalTimestamp}, nil
}

// Restore the two linked descriptions of the member's keyed access path.
// Each contains the saved PowerPC method that builds an index key from a record.
func (o Object) keyedRecordStorage(p MemberPlacement, width, fields int, savedIndex, index, owner, updated uint64, user, unique bool, levelID uint16) ([]byte, storage.Reader, error) {
	h, data, err := o.recordStorage(p, width+1, fields, owner, updated, user)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	base := o.Sections[0].Address
	var stride [4]byte
	if _, err := starfile.ReadFullAt(data, stride[:], 24); err != nil {
		return nil, nil, err
	}
	rows := be.Uint64(h[0x128:])
	if be.Uint32(stride[:]) != uint32(width+1) || rows != be.Uint64(h[0x130:]) || (rows == 0) != (savedIndex == 0) ||
		rows > uint64(data.Size()-32)/uint64(width+1) {
		return nil, nil, nil
	}
	first := be.Uint64(h[0x1a0:]) - base
	second := be.Uint64(h[0x1e0:]) - p.Storage
	uniquePath := be.Uint64(h[0x1c0:])
	if first > pageSize-32 || first%16 != 0 || second <= first || second > pageSize ||
		(unique && uniquePath != base+first) || (!unique && uniquePath != 0) {
		return nil, nil, nil
	}
	n := second - first
	if n < 0x58 || n > pageSize-second {
		return nil, nil, nil
	}
	// An omitted private index may already have both generations in the
	// saved empty record store. The common index pointer in the two key
	// descriptions identifies it even after the member level has changed.
	flags := be.Uint64(h[first+0x20:])
	if savedIndex == 0 && ((unique && flags == 0x0000000102002017) || (!unique && flags == 0x0000000100002017)) {
		indexID := be.Uint64(h[first+0x10:])
		if indexID == 0 || indexID&segmentOffsetMask != 0 || be.Uint64(h[0x1a8:]) != 1 {
			return nil, nil, nil
		}
		if err := relocateMemberKeyChain(h, base, p.Storage, map[uint64]uint64{indexID: index}); err != nil {
			return nil, nil, err
		}
		if err := bindActiveMemberKey(h, base, p.Storage, indexID, index); err != nil {
			return nil, nil, err
		}
		be.PutUint64(h[0x160:], 0)
		be.PutUint32(h[0x1b4:], 2)
		return h, data, nil
	}
	if savedIndex != 0 && (flags == 0x0000000102000017 || !unique && flags == 0x0000000100000017) {
		if err := relocateMemberKeyChain(h, base, p.Storage, map[uint64]uint64{savedIndex: index}); err != nil {
			return nil, nil, err
		}
		if err := bindActiveMemberKey(h, base, p.Storage, savedIndex, index); err != nil {
			return nil, nil, err
		}
		return h, data, nil
	}
	kind := uint64(0x0000000102000007)
	installedKind := uint64(0x0000000112005047)
	populatedDuplicate := savedIndex != 0 && !unique && flags == 0x0000000100002007
	if populatedDuplicate {
		kind, installedKind = flags, 0x0000000110005447
	}
	if savedIndex == 0 {
		savedIndex = be.Uint64(h[first+0x10:])
		// The low two SID bytes also terminate the catalog member level ID.
		if savedIndex == 0 || savedIndex&segmentOffsetMask != 0 || uint16(savedIndex>>24) != levelID {
			return nil, nil, nil
		}
		kind |= 0x2000
		installedKind = 0x0000000102005047
		if !unique {
			kind = 0x0000000100002007
			installedKind = 0x0000000100005447
		}
		// Creating the omitted access path binds both descriptions in a
		// new generation. The record store still has no live records.
		be.PutUint16(h[0xa6:], 1)
		be.PutUint64(h[0x160:], 0)
		be.PutUint32(h[0x1b4:], 2)
	}
	lock := be.Uint64(h[first+0x38:])
	if be.Uint64(h[first+8:]) != n ||
		be.Uint64(h[first:]) != 0 || be.Uint64(h[first+0x10:]) != savedIndex ||
		be.Uint64(h[first+0x20:]) != kind || be.Uint64(h[first+0x28:]) != base+first+0x50 ||
		(lock != 0 && lock != 0x500000000000) || len(bytes.Trim(h[second:second+n], "\x00")) != 0 {
		return nil, nil, nil
	}
	if be.Uint64(h[0x1a8:]) != 1 {
		return nil, nil, nil
	}
	be.PutUint16(h[0xf2:], 0)
	be.PutUint64(h[0x1a0:], p.Storage+first)
	if unique {
		be.PutUint64(h[0x1c0:], p.Storage+first)
	}
	// The restore records the live row count even when the saved slot is zero.
	be.PutUint64(h[0x328:], rows)
	link := h[first:second]
	be.PutUint64(link[0x10:], index)
	be.PutUint64(link[0x18:], 0)
	copy(h[second:], link)
	installed := h[second : second+n]
	be.PutUint64(installed, p.Storage+first)
	be.PutUint64(installed[0x20:], installedKind)
	be.PutUint64(installed[0x28:], p.Storage+second+0x50)
	be.PutUint64(installed[0x38:], 0x500000000000)
	be.PutUint64(link[0x20:], kind|0x10)
	be.PutUint64(link[0x28:], p.Storage+first+0x50)
	be.PutUint64(link[0x38:], 0)
	if populatedDuplicate {
		// A saved populated access path becomes the live generation.
		// The permanent comparison points to the newly bound active copy.
		be.PutUint64(link[0x20:], 0x0000000100000017)
		be.PutUint64(link[0x30:], p.Storage+second)
	}
	return h, data, nil
}

type keyedMember struct {
	restoredMember
	index, indexSpace            []byte
	indexExtent                  []byte
	overflow, lobTable, lobIndex storage.Reader
	indexTags                    []int
}

// A populated member can keep the active generation immediately after
// its key chain. Both generations contain the same compiled extraction code.
func bindActiveMemberKey(h []byte, old, base, savedIndex, index uint64) error {
	be := binary.BigEndian
	first := be.Uint64(h[0x1a0:]) - base
	active := be.Uint64(h[0x1e0:]) - base
	if first > uint64(len(h)) || active > uint64(len(h)) || active < first || active-first < 0x58 || active-first > uint64(len(h))-active {
		return fmt.Errorf("ibmi save: invalid active member key extent")
	}
	original, live := h[first:active], h[active:active+(active-first)]
	flags := be.Uint64(live[0x20:])
	installed := uint64(0x0000000112005047)
	savedFlags := uint64(0x0000000112001047)
	switch be.Uint64(original[0x20:]) {
	case 0x0000000102000017:
	case 0x0000000100000017:
		installed = 0x0000000110005447
		savedFlags = installed
	case 0x0000000100002017:
		installed = 0x0000000100005447
		savedFlags = installed
	case 0x0000000102002017:
		installed = 0x0000000102005047
		savedFlags = installed
	default:
		return fmt.Errorf("ibmi save: unsupported active member key flags")
	}
	if be.Uint64(original[8:]) != uint64(len(original)) ||
		be.Uint64(live) != old+first || be.Uint64(live[8:]) != uint64(len(live)) || be.Uint64(live[16:]) != savedIndex ||
		be.Uint64(live[24:]) != 0 || (flags != savedFlags && flags != installed) || be.Uint64(live[0x28:]) != old+active+0x50 ||
		!bytes.Equal(original[0x50:], live[0x50:]) {
		return fmt.Errorf("ibmi save: inconsistent active member key generation")
	}
	be.PutUint64(live, base+first)
	be.PutUint64(live[16:], index)
	be.PutUint64(live[0x20:], installed)
	be.PutUint64(live[0x28:], base+active+0x50)
	if installed == 0x0000000110005447 {
		be.PutUint64(original[0x30:], base+active)
		be.PutUint64(original[0x38:], 0)
		be.PutUint16(h[0xf2:], 0)
	} else {
		be.PutUint64(live[0x38:], 0x500000000000)
	}
	return nil
}

func (m DatabaseMember) restorePrivateIndex(p MemberPlacement, index, auxiliary, owner, updated uint64, user bool, extent uint64) ([]byte, []byte, []int, error) {
	obj := m.index
	space := obj.Sections[len(obj.Sections)-1]
	var pointer [32]byte
	if _, err := starfile.ReadFullAt(space.Data, pointer[:], pageSize); err != nil {
		return nil, nil, nil, err
	}
	be := binary.BigEndian
	member := be.Uint64(pointer[8:])
	if member&^segmentOffsetMask != m.Descriptor || !validIndexMemberOffset(obj.Sections[0].LogicalSize, member&segmentOffsetMask) || be.Uint64(pointer[24:]) != 0 {
		return nil, nil, nil, nil
	}
	var identity [8]byte
	ip := obj.Sections[0]
	if ip.Data == nil {
		return nil, nil, nil, fmt.Errorf("ibmi save: missing access path primary")
	}
	if _, err := starfile.ReadFullAt(ip.Data, identity[:], 0x58); err != nil {
		return nil, nil, nil, err
	}
	bindings := map[uint64]uint64{ip.Address: index, space.Address: auxiliary, m.Descriptor: p.Descriptor,
		be.Uint64(identity[:]): owner, m.storage.Sections[0].Address: p.Storage}
	if extent != 0 {
		bindings[obj.Sections[1].Address] = extent
	}
	return obj.restoreMemberIndex(bindings, updated, user)
}

func implicitMemberFormat(descriptor []byte, address uint64) {
	// An implicit external format ends with a six-byte empty table.
	be := binary.BigEndian
	table := be.Uint64(descriptor[0x160:]) - address
	clear(descriptor[table:])
	be.PutUint32(descriptor[table:], 6)
	be.PutUint32(descriptor[0x11c:], 6)
	be.PutUint64(descriptor[0x148:], address+((table+21)&^15))
	descriptor[0x60a] |= 0x80
	descriptor[0x60b] &^= 0x80
}
