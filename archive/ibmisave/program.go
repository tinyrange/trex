package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

func (o Object) isRS540Program() bool {
	return o.Release == 0x4100 && (o.TargetRelease == 0x4105 || o.TargetRelease == 0x3800) &&
		(o.Type == 0x0201 || o.Type == 0x0202 || o.Type == 0x0203)
}

// RelocateProgramAuxiliary relocates the owner in a complete RS540 0018,
// stored-form 0022 or two-page 0028 section. Only the owner changes during
// bulk restoration. Borrow the rest of the section from its optical stream.
func (o Object) RelocateProgramAuxiliary(section int, owner uint64) (storage.Reader, error) {
	if !o.isRS540Program() {
		return nil, fmt.Errorf("ibmi save: expected an RS540 program")
	}
	if section < 1 || section >= len(o.Sections) || owner == 0 || owner&0xffffff != 0 {
		return nil, fmt.Errorf("ibmi save: invalid auxiliary section index or owning segment address")
	}
	s := o.Sections[section]
	size := int64(s.LogicalSize)
	if s.Data == nil || size < pageSize || size > 1<<24 || size%pageSize != 0 || s.Data.Size() != size {
		return nil, fmt.Errorf("ibmi save: incomplete or unsupported program auxiliary size")
	}
	var header [24]byte
	if _, err := starfile.ReadFullAt(s.Data, header[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if int64(be.Uint16(header[2:]))*512 != size || be.Uint64(header[8:]) != o.Sections[0].Address {
		return nil, fmt.Errorf("ibmi save: unexpected program auxiliary size or saved owner")
	}
	var valid bool
	switch be.Uint16(header[:]) {
	case 0x18:
		flags := be.Uint32(header[4:])
		valid = flags == 0x039000a3 || flags == 0x03900023
	case 0x22:
		var marker [8]byte
		if _, err := starfile.ReadFullAt(s.Data, marker[:], 40); err != nil {
			return nil, err
		}
		valid = be.Uint32(header[4:]) == 0x039000b3 && be.Uint64(marker[:]) == 0x20
	case 0x28:
		valid = be.Uint64(header[:]) == 0x00280010039000a4
	}
	if !valid {
		return nil, fmt.Errorf("ibmi save: unsupported program auxiliary header")
	}
	be.PutUint64(header[8:], owner)
	if o.Type == 0x0202 && be.Uint16(header[:]) == 0x18 && be.Uint64(header[16:]) == 0x0001000000000000 {
		be.PutUint64(header[16:], 0x0001030000000000)
	}
	return storage.Compose(storage.Range{Source: bytes.NewReader(header[:]), Length: int64(len(header))},
		storage.Range{Source: s.Data, Offset: int64(len(header)), Length: size - int64(len(header))})
}

// RestoreProgramAuxiliary restores a complete RS540 auxiliary with the
// segment bases in save-descriptor order. Expanded 0022 data contains
// aligned segment links. The 0002 form has a vector of 16-byte ranges
// into its companion 0019. Other payloads retain their optical bytes.
func (o Object) RestoreProgramAuxiliary(section int, installed []uint64) (storage.Reader, error) {
	if !o.isRS540Program() || section < 1 || section >= len(o.Sections) || len(installed) != len(o.Sections) {
		return nil, fmt.Errorf("ibmi save: expected RS540 program and complete placement")
	}
	type target struct {
		addr  uint64
		size  uint32
		index int
	}
	targets := make(map[uint64]target, len(installed))
	used := make(map[uint64]bool, len(installed))
	for i, s := range o.Sections {
		addr := installed[i]
		if s.Address == 0 || s.Address&segmentOffsetMask != 0 || s.LogicalSize == 0 || s.LogicalSize > 1<<24 || addr == 0 || addr&segmentOffsetMask != 0 || targets[s.Address].size != 0 || used[addr] {
			return nil, fmt.Errorf("ibmi save: invalid linkage placement for section %d", i)
		}
		targets[s.Address] = target{addr, s.LogicalSize, i}
		used[addr] = true
	}
	s := o.Sections[section]
	if s.LogicalSize%pageSize != 0 || s.Data == nil || s.Data.Size() != int64(s.LogicalSize) {
		return nil, fmt.Errorf("ibmi save: incomplete auxiliary")
	}
	be := binary.BigEndian
	var header [pageSize]byte
	if _, err := starfile.ReadFullAt(s.Data, header[:], 0); err != nil {
		return nil, err
	}
	role := be.Uint16(header[:])
	if role != 2 && role != 0x19 && (role != 0x22 || be.Uint64(header[40:]) != 0) {
		return o.RelocateProgramAuxiliary(section, installed[0])
	}
	dataOffset := uint64(pageSize)
	if role == 2 {
		ptr := be.Uint64(header[24:])
		dataOffset = ptr & segmentOffsetMask
		if dataOffset != 32 && (dataOffset == 0 || dataOffset%pageSize != 0) {
			return nil, fmt.Errorf("ibmi save: invalid associated space data offset %#x", dataOffset)
		}
	}
	inlineSpace := role == 2 && dataOffset == 32
	if uint64(s.LogicalSize) <= dataOffset || uint32(be.Uint16(header[2:]))*512 != s.LogicalSize || (role == 0x22 && be.Uint64(header[8:]) != o.Sections[0].Address) || be.Uint64(header[8:]) == 0 || be.Uint64(header[8:])&segmentOffsetMask != 0 || be.Uint64(header[24:]) != s.Address+dataOffset {
		return nil, fmt.Errorf("ibmi save: invalid auxiliary header or space pointer")
	}
	be.PutUint64(header[8:], installed[0])
	be.PutUint64(header[24:], installed[section]+dataOffset)
	if role != 0x22 {
		flags := be.Uint32(header[4:])
		state := be.Uint64(header[16:])
		if (flags != 0x038000b1 && (role != 2 || flags != 0x03800091) && !(inlineSpace && flags == 0x03880091)) || (state != 0x0001000000000000 && state != 0x0001030000000000) {
			return nil, fmt.Errorf("ibmi save: unsupported associated space header")
		}
		be.PutUint64(header[16:], 0x0001030000000000)
		firstRange := be.Uint64(header[32:])
		prefix := header[:]
		if dataOffset > pageSize {
			prefix = make([]byte, dataOffset)
			copy(prefix, header[:])
			if _, err := starfile.ReadFullAt(s.Data, prefix[pageSize:], pageSize); err != nil {
				return nil, err
			}
		}
		if inlineSpace {
			be.PutUint32(header[4:], 0x03800091)
		} else if role == 2 {
			for i := 32; i+16 <= len(prefix); i += 16 {
				ptr := be.Uint64(prefix[i:])
				if ptr == 0 {
					break
				}
				t, ok := targets[ptr&^segmentOffsetMask]
				offset := ptr & segmentOffsetMask
				size := be.Uint64(prefix[i+8:])
				if ptr == 0xff000000 && size == 0 {
					continue
				}
				if !ok || offset >= uint64(t.size) || size > uint64(t.size)-offset {
					return nil, fmt.Errorf("ibmi save: invalid associated space range at %#x", i)
				}
				var companion [2]byte
				source := o.Sections[t.index].Data
				if source == nil {
					return nil, fmt.Errorf("ibmi save: missing companion space")
				}
				if _, err := starfile.ReadFullAt(source, companion[:], 0); err != nil {
					return nil, err
				}
				if be.Uint16(companion[:]) != 0x19 {
					return nil, fmt.Errorf("ibmi save: range at %#x must name 0019", i)
				}
				be.PutUint64(prefix[i:], t.addr+offset)
			}
		}
		// SQL packages also store typed space pointers in the associated
		// space body. Bind pointers to the companion named by the range list.
		if o.Type == 0x0202 && role == 2 && !inlineSpace && firstRange != 0 {
			t, ok := targets[firstRange&^segmentOffsetMask]
			if ok && t.index != section {
				data, err := starfile.ReadAll(s.Data)
				if err != nil {
					return nil, err
				}
				copy(data, prefix)
				for off := int(dataOffset); off+16 <= len(data); off += 16 {
					if be.Uint64(data[off:]) == 1<<63 && be.Uint64(data[off+8:]) == firstRange {
						be.PutUint64(data[off+8:], t.addr+(firstRange&segmentOffsetMask))
					}
				}
				return bytes.NewReader(data), nil
			}
		}
		return storage.Compose(storage.Range{Source: bytes.NewReader(prefix), Length: int64(len(prefix))}, storage.Range{Source: s.Data, Offset: int64(len(prefix)), Length: s.Data.Size() - int64(len(prefix))})
	}
	flags, state := be.Uint32(header[4:]), be.Uint64(header[16:])
	if flags&^0x00020000 != 0x039000b3 || (state != 0x0001030000000000 && !((flags == 0x039200b3 || o.Type == 0x0202) && state == 0x0001000000000000)) {
		return nil, fmt.Errorf("ibmi save: unsupported expanded linkage header")
	}
	be.PutUint32(header[4:], 0x039000b3)
	be.PutUint64(header[16:], 0x0001030000000000)
	b := make([]byte, s.LogicalSize)
	copy(b, header[:])
	if _, err := starfile.ReadFullAt(s.Data, b[pageSize:], pageSize); err != nil {
		return nil, err
	}
	for i := pageSize; i < len(b); i += 8 {
		word := be.Uint64(b[i:])
		t, ok := targets[word&^segmentOffsetMask]
		offset := word & segmentOffsetMask
		if ok && offset < uint64(t.size) {
			be.PutUint64(b[i:], t.addr+offset)
		}
	}
	return bytes.NewReader(b), nil
}
