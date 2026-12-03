package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

const segmentOffsetMask = uint64(1<<24 - 1)

type programBinding uint8

const (
	qsysBinding programBinding = iota
	qfileinBinding
	qfileiplBinding
)

// RestoreProgramPrimary restores an RS540 program primary and its section descriptors.
// installed supplies the new segment addresses in save descriptor order.
// library is the QSYS library context address. The header TOD and the history
// event time are supplied separately because the restore records them at
// different points. Stored program bodies are borrowed from the optical stream.
func (o Object) RestoreProgramPrimary(installed []uint64, library, tod uint64, event time.Time) (storage.Reader, error) {
	return o.restoreProgramPrimary(installed, library, tod, event, qsysBinding, nil)
}

// RestoreBootstrapProgramPrimary restores the expanded primary and its bindings
// for a four-section QFILEIN installer program in QINSTALL.
func (o Object) RestoreBootstrapProgramPrimary(installed []uint64, library, tod uint64, event time.Time) (storage.Reader, error) {
	return o.restoreProgramPrimary(installed, library, tod, event, qfileinBinding, nil)
}

// RestoreIPLProgramPrimary restores the optical IPL program's initial binding
// in QINSTALL before QFILEIN is processed.
func (o Object) RestoreIPLProgramPrimary(installed []uint64, library, tod uint64, event time.Time) (storage.Reader, error) {
	return o.restoreProgramPrimary(installed, library, tod, event, qfileiplBinding, nil)
}

func (o Object) restoreProgramPrimary(installed []uint64, library, tod uint64, event time.Time, binding programBinding, owner *uint64) (storage.Reader, error) {
	bootstrap := binding != qsysBinding
	if !o.isRS540Program() || (bootstrap && o.Type != 0x0201) ||
		len(o.Sections) < 2 || len(installed) != len(o.Sections) || library == 0 || library&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid RS540 program form or library context")
	}
	roles := []uint16{1}
	be := binary.BigEndian
	var sectors uint32
	var expanded bool
	destinations := make(map[uint64]uint64)
	used := make(map[uint64]bool)
	for i, s := range o.Sections {
		if s.Data == nil || s.Data.Size() != int64(s.LogicalSize) || s.LogicalSize == 0 || s.LogicalSize > 1<<24 ||
			s.LogicalSize%pageSize != 0 || s.Address == 0 || s.Address&segmentOffsetMask != 0 || destinations[s.Address] != 0 ||
			installed[i] == 0 || installed[i]&segmentOffsetMask != 0 || used[installed[i]] {
			return nil, fmt.Errorf("ibmi save: invalid program section or placement %d", i)
		}
		destinations[s.Address] = installed[i]
		used[installed[i]] = true
		sectors += s.LogicalSize / 512
		if i == 0 {
			continue
		}
		var header [48]byte
		if _, err := starfile.ReadFullAt(s.Data, header[:], 0); err != nil {
			return nil, err
		}
		roles = append(roles, be.Uint16(header[:]))
		if roles[i] == 0x22 {
			expanded = be.Uint64(header[40:]) == 0
		}
		if _, err := o.RestoreProgramAuxiliary(i, installed); err != nil {
			return nil, fmt.Errorf("ibmi save: %s section %d: %w", o.Name, i, err)
		}
	}
	core := slices.Index(roles, 2)
	if core == -1 {
		core = len(roles)
	} else {
		for _, role := range roles[core+1:] {
			if role != 0x19 {
				return nil, fmt.Errorf("ibmi save: unsupported associated space order %x", roles)
			}
		}
	}
	bootstrapRoles := slices.Equal(roles[:core], []uint16{1, 0x22, 0x18, 0x28})
	packageRoles := o.Type == 0x0202 && slices.Equal(roles[:core], []uint16{1, 0x18, 0x28})
	if !(bootstrapRoles || packageRoles || slices.Equal(roles[:core], []uint16{1, 0x28}) ||
		slices.Equal(roles[:core], []uint16{1, 0x22, 0x28}) || slices.Equal(roles[:core], []uint16{1, 0x18, 0x22, 0x28})) ||
		(bootstrap && (!bootstrapRoles || core != len(roles))) {
		return nil, fmt.Errorf("ibmi save: unsupported program section roles %x", roles)
	}
	s := o.Sections[0]
	if roles[1] == 0x28 || packageRoles {
		var form [1]byte
		if _, err := starfile.ReadFullAt(s.Data, form[:], pageSize+5); err != nil {
			return nil, err
		}
		expanded = form[0]&0xa0 != 0xa0
	}
	size := 2 * pageSize
	if bootstrap && !expanded {
		return nil, fmt.Errorf("ibmi save: bootstrap requires an expanded primary")
	}
	if expanded {
		size = int(s.LogicalSize)
	}
	if s.LogicalSize < 2*pageSize {
		return nil, fmt.Errorf("ibmi save: short primary")
	}
	pages := make([]byte, size)
	if _, err := starfile.ReadFullAt(s.Data, pages[:], 0); err != nil {
		return nil, err
	}
	h, p := pages[:pageSize], pages[pageSize:2*pageSize]
	if be.Uint16(h) != 1 || be.Uint32(h[4:])&^0x00020000 != 0x03900033 || uint32(be.Uint16(h[2:]))*512 != s.LogicalSize || be.Uint64(h[8:]) != s.Address ||
		be.Uint64(h[0x70:]) != s.Address+pageSize || be.Uint32(h[0x184:]) != 15 ||
		!bytes.Equal(h[0x18b:0x18f], []byte{0xc8, 0xc9, 0xe2, 0xe3}) || h[0x189] > 15 {
		return nil, fmt.Errorf("ibmi save: unexpected primary header or history ring")
	}
	// Live pointer fields can extend beyond the stored length of a packed
	// section. Its opaque payload can also contain saved addresses that survive
	// restore, so visit only control fields and the section descriptor table.
	table := be.Uint64(p[0x10:])
	tableAt := int(table & segmentOffsetMask)
	tableEnd := tableAt + 16 + core*48
	if table&^segmentOffsetMask != s.Address || tableAt < pageSize+0x100 || tableEnd > int(s.LogicalSize) {
		return nil, fmt.Errorf("ibmi save: invalid program descriptor table location")
	}
	if tableEnd > len(pages) {
		tail := make([]byte, tableEnd-len(pages))
		if _, err := starfile.ReadFullAt(s.Data, tail, int64(len(pages))); err != nil {
			return nil, err
		}
		pages = append(pages, tail...)
		h, p = pages[:pageSize], pages[pageSize:2*pageSize]
	}
	if be.Uint32(pages[tableAt+4:]) != uint32(core) {
		return nil, fmt.Errorf("ibmi save: unexpected program section descriptor count")
	}
	for i, section := range o.Sections[:core] {
		pos := tableAt + 16 + i*48
		if be.Uint64(pages[pos:]) != section.Address {
			return nil, fmt.Errorf("ibmi save: unexpected descriptor address at %d", i)
		}
		if !expanded {
			be.PutUint64(pages[pos:], installed[i])
		}
	}
	if expanded {
		if p[5] != 0 && p[5] != 1 && p[5] != 2 && p[5] != 0x50 {
			return nil, fmt.Errorf("ibmi save: unsupported bootstrap primary state")
		}
		desc := tableAt + 16
		extension := be.Uint64(p[0x18:])
		start := int(extension & segmentOffsetMask)
		if extension&^segmentOffsetMask != s.Address || start < 0x280 || start >= len(pages) || start%8 != 0 {
			return nil, fmt.Errorf("ibmi save: invalid primary extension address")
		}
		// The control fields on page one also precede a large export extension.
		for pos := min(start, pageSize); pos < len(pages); pos += 8 {
			// Descriptor +24 retains the original address even in the
			// two expanded variants that carry a nonzero saved copy.
			if pos >= desc && pos < desc+48*core && (pos-desc)%48 == 24 {
				continue
			}
			word := be.Uint64(pages[pos:])
			if base, ok := destinations[word&^segmentOffsetMask]; ok {
				be.PutUint64(pages[pos:], base|(word&segmentOffsetMask))
			}
		}

	} else {
		fields := []int{8, 0x10, 0x18, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x70, 0x78, 0x80, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0}
		if o.Type == 0x0203 {
			fields = append(fields, 0x20, 0x60, 0x68)
		}
		if roles[1] == 0x18 {
			fields = append(fields, 0x100)
		}
		for _, pos := range fields {
			word := be.Uint64(p[pos:])
			if word == 0 && o.Type == 0x0203 {
				continue
			}
			base, ok := destinations[word&^segmentOffsetMask]
			if !ok {
				return nil, fmt.Errorf("ibmi save: unexpected primary pointer at %#x", pos)
			}
			be.PutUint64(p[pos:], base|(word&segmentOffsetMask))
		}
		p[5] |= 8
	}

	if p[5]&0x50 == 0x50 {
		p[5] |= 4
	}
	be.PutUint32(h[4:], 0x03900033)
	be.PutUint64(h[8:], installed[0])
	if be.Uint64(h[16:]) == 0x0001000000000000 {
		be.PutUint64(h[16:], 0x0001030000000000)
	}
	optional := be.Uint64(h[0x18:])
	if base, ok := destinations[optional&^segmentOffsetMask]; ok {
		be.PutUint64(h[0x18:], base|(optional&segmentOffsetMask))
	}
	be.PutUint32(h[0x48:], sectors)
	if owner != nil {
		saved := be.Uint64(h[0x58:])
		if saved&segmentOffsetMask != 0 || *owner&segmentOffsetMask != 0 || (saved == 0) != (*owner == 0) {
			return nil, fmt.Errorf("ibmi save: unresolved program owner")
		}
		be.PutUint64(h[0x58:], *owner)
	}
	be.PutUint64(h[0x68:], library)
	be.PutUint64(h[0x70:], installed[0]+pageSize)
	if expanded {
		h[0x79] &^= 2
	} else {
		h[0x79] |= 2
	}
	if binding == qfileiplBinding {
		h[0xc8] &^= 0xc0
	} else if binding == qfileinBinding {
		h[0xc8] |= 0xc0
		h[0xc9] |= 1
	}
	be.PutUint64(h[0x80:], tod)
	be.PutUint16(h[0xa6:], uint16(1-(h[0xc8]>>7)))
	clear(h[0xce:0xe0])
	be.PutUint16(h[0xf0:], 1)
	clear(h[0x140:0x148])
	if binding == qfileiplBinding {
		be.PutUint32(h[0x140:], 1)
	}
	cursor := int(h[0x189])
	if cursor == 15 {
		cursor = 0
		h[0x188]++
	}
	h[0x189] = byte(cursor + 1)
	record := h[0x190+16*cursor : 0x1a0+16*cursor]
	event = event.UTC()
	century := event.Year()/100 - 19
	if century < 0 || century > 99 {
		return nil, fmt.Errorf("ibmi save: history time outside packed century range")
	}
	clear(record)
	record[0], record[8], record[9] = 0x0e, 0x05, 0x40
	for i, v := range []int{century, event.Year() % 100, int(event.Month()), event.Day(), event.Hour(), event.Minute(), event.Second()} {
		record[i+1] = byte((v/10)<<4 | v%10)
	}
	if expanded {
		return bytes.NewReader(pages), nil
	}
	return storage.Compose(storage.Range{Source: bytes.NewReader(pages[:]), Length: int64(len(pages))},
		storage.Range{Source: s.Data, Offset: int64(len(pages)), Length: int64(s.LogicalSize) - int64(len(pages))})
}
