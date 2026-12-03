package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// A saved *SAVF has a catalog device-file declaration and a separate,
// unnamed-in-the-library 1390 data object identified by its qualified name.
type saveFile struct {
	name, owner     string
	raw, attributes []byte
	object          *Object
}

func (a *Archive) saveFiles() ([]saveFile, error) {
	type key struct {
		group int
		name  string
	}
	payloads := make(map[key]*Object)
	for i := range a.Objects {
		o := &a.Objects[i]
		if o.Type == 0x1390 {
			k := key{o.Group, string(o.RawName)}
			if _, ok := payloads[k]; ok {
				return nil, fmt.Errorf("ibmi save: ambiguous save-file payload %s", o.Name)
			}
			payloads[k] = o
		}
	}
	var result []saveFile
	err := a.visitRS540Attributes(0x1901, func(src catalogSource, row []byte, attr star.File) error {
		if attr.Size() != 0x1030 {
			return nil
		}
		d, err := star.ReadAll(attr)
		if err != nil {
			return err
		}
		be := binary.BigEndian
		if be.Uint16(d[0x102e:]) != 0x1390 {
			return nil
		}
		obj := payloads[key{src.group, string(d[0x1010:0x102e])}]
		if obj == nil || !bytes.Equal(d[0x1010:0x101a], row[:10]) || textIdentifier(d[0x101a:0x1024]) != src.library ||
			be.Uint32(d) != 1 || be.Uint32(d[4:]) != pageSize || be.Uint16(d[0xca:]) != 0xff9c ||
			len(obj.Sections) != 4 {
			return fmt.Errorf("ibmi save: inconsistent save-file declaration for %s", identifier(row[:30]))
		}
		result = append(result, saveFile{identifier(row[:30]), textIdentifier(row[32:62]), bytes.Clone(row[:30]), d, obj})
		return nil
	})
	return result, err
}

// RS540 uses the generic single-format device record and the save-file entry
// in QDMEPTB's device operation table. The catalog supplies the file options.
func (s saveFile) deviceBody(format, operations []byte, file, payload uint64) ([]byte, error) {
	be := binary.BigEndian
	d := s.attributes
	if len(format) != 0xc2 || be.Uint32(format) != 0x30 || be.Uint32(format[8:]) != uint32(len(format)) ||
		len(operations) != 0x28 || be.Uint32(operations[36:]) != 16 || be.Uint32(d[24:]) != 0x370 {
		return nil, fmt.Errorf("ibmi save: unsupported RS540 save-file device format")
	}
	body := make([]byte, pageSize)
	for i, v := range []uint32{0x40000000, 0x370, 0x1470, 0xb0, 0x140, 0x1c6, 0x260, 0, 0x2a0} {
		be.PutUint32(body[4*i:], v)
	}
	be.PutUint64(body[0x48:], file+0x1900)
	body[0xa0] = d[0x12]
	copy(body[0xb0:], []byte{0xc4, 0xe2}) // DS device support
	subtype := be.Uint16(d[0xdc:])
	be.PutUint32(body[0xf0:], uint32(subtype))
	body[0x102] = 0xd5
	copy(body[0x124:], []byte{0x5c, 0xd5, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
	copy(body[0x140:0x144], d[0x34:0x38])
	copy(body[0x144:0x14e], d[0x70:0x7a])
	be.PutUint16(body[0x156:], 1)
	copy(body[0x158:], operations)
	copy(body[0x180:0x18a], d[0x70:0x7a])
	be.PutUint16(body[0x18a:], 0x918)
	be.PutUint16(body[0x1ac:], 3)
	body[0x1ae] = 0x0a
	be.PutUint32(body[0x260:], 2)
	be.PutUint16(body[0x264:], 0x30)
	be.PutUint16(body[0x26e:], 0x3000)
	be.PutUint64(body[0x278:], file+0x1900)
	be.PutUint64(body[0x288:], payload+0x1300)
	be.PutUint16(body[0x290:], 0x4111)
	copy(body[0x2a0:], d[0x10:0xc8])
	be.PutUint32(body[0x2ac:], 0x210)
	clear(body[0x2d4:0x2d8])
	be.PutUint32(body[0x35c:], 1)
	record := body[0x370:]
	copy(record, format)
	be.PutUint16(record[0x20:], subtype)
	copy(record[0x30:0x3a], s.raw[:10])
	copy(record[0xb8:0xc2], s.raw[:10])
	return body, nil
}

func (s saveFile) restore(placement []uint64, library, owner, tod uint64, format, operations []byte) ([]databaseSegment, error) {
	be := binary.BigEndian
	if len(placement) != 5 || library == 0 || owner == 0 || (library|owner)&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid save-file placements")
	}
	used := map[uint64]bool{0: true, library: true, owner: true}
	for _, a := range placement {
		if a&segmentOffsetMask != 0 || used[a] {
			return nil, fmt.Errorf("ibmi save: invalid save-file address %#x", a)
		}
		used[a] = true
	}
	file, payload := placement[0], placement[1]
	body, err := s.deviceBody(format, operations, file, payload)
	if err != nil {
		return nil, err
	}
	h := databaseSpace(0x1901, s.raw, body, file, library, owner, be.Uint16(s.attributes[0xcc:]), tod)
	be.PutUint32(h[4:], 0x03800090)
	be.PutUint16(h[0x42:], 0x8000)
	be.PutUint32(h[0x7c:], 0x01000000)
	parts := []databaseSegment{{file, h, []int{0x40, 0x270, 0x280}}}
	sec := s.object.Sections
	for i, z := range sec {
		if z.Data == nil || z.LogicalSize > 1<<24 || z.LogicalSize%pageSize != 0 {
			return nil, fmt.Errorf("ibmi save: invalid save-file extent")
		}
		off := z.Address & segmentOffsetMask
		want := uint64(0)
		if i == 1 || i == 2 {
			want = pageSize
		}
		end := int64(off) + z.Data.Size()
		if off != want || z.Data.Size()%pageSize != 0 || z.LogicalSize < 2*pageSize || end > int64(z.LogicalSize) || (i != 1 && end != int64(z.LogicalSize)) {
			return nil, fmt.Errorf("ibmi save: invalid save-file section %d", i)
		}
		b := make([]byte, z.LogicalSize)
		if _, err := star.ReadFullAt(z.Data, b[off:end], 0); err != nil {
			return nil, err
		}
		var tags []int
		switch i {
		case 0:
			if len(b) != 2*pageSize || be.Uint64(b[0x258:]) != z.Address+0x400 || be.Uint64(b[0x2c0:]) != sec[2].Address-pageSize || be.Uint64(b[pageSize:]) != sec[1].Address-pageSize {
				return nil, fmt.Errorf("ibmi save: invalid 1390 extent directory")
			}
			be.PutUint64(b[8:], payload)
			be.PutUint64(b[24:], placement[4]+pageSize)
			be.PutUint64(b[0x58:], owner)
			be.PutUint64(b[0x70:], payload+0x200)
			be.PutUint64(b[0x80:], tod)
			be.PutUint32(b[0xa4:], 1)
			be.PutUint16(b[0xf0:], 1)
			be.PutUint64(b[0x258:], payload+0x400)
			be.PutUint64(b[0x2c0:], placement[3])
			be.PutUint64(b[pageSize:], placement[2])
		case 1, 2:
			kind := uint16(0xd)
			if i == 2 {
				kind = 0x28
			}
			be.PutUint16(b, kind)
			be.PutUint16(b[2:], uint16(z.LogicalSize/512))
			be.PutUint32(b[4:], 0x03b000a4)
			be.PutUint64(b[8:], payload)
			be.PutUint64(b[16:], 0x0001070000000000)
		case 3:
			if len(b) != 2*pageSize || be.Uint32(b[pageSize:]) != 16 || be.Uint32(b[pageSize+4:]) != 2 {
				return nil, fmt.Errorf("ibmi save: invalid save-file owner directory")
			}
			be.PutUint64(b[8:], payload)
			be.PutUint64(b[24:], placement[4]+pageSize)
			be.PutUint64(b[pageSize+24:], file+0x1900)
			be.PutUint64(b[pageSize+40:], file+0x1900)
			tags = []int{16, 32}
		}
		parts = append(parts, databaseSegment{placement[i+1], b, tags})
	}
	return parts, nil
}
