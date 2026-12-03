package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// RestoreExitRegistry binds the four objects of the RS540 QUSRSYS exit
// registry. Offsets identify the aligned MI pointers that need disk tags.
func (o Object) RestoreExitRegistry(installed, library, owner, tod uint64, spaces, programs map[string]uint64) ([]byte, []int, error) {
	registry := []string{"QUSEXRGOBJ", "QUSAVL0", "QUSEXP0", "QUSEPG0"}
	if spaces[o.Name] != installed || len(o.Sections) != 1 || (o.Type != 0x1913 && o.Type != 0x1953) {
		return nil, nil, fmt.Errorf("ibmi save: unexpected exit registry object")
	}
	if o.Type == 0x1953 {
		library = 0
	}
	r, err := o.RestoreDataSpace(installed, library, owner, tod)
	if err != nil {
		return nil, nil, err
	}
	data, err := star.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	body := data[pageSize:]
	var tags []int
	bind := func(at int, target, offset uint64) error {
		if target == 0 || target&segmentOffsetMask != 0 || be.Uint64(body[at+8:])&segmentOffsetMask != offset {
			return fmt.Errorf("ibmi save: unresolved registry pointer in %s at %#x", o.Name, at)
		}
		be.PutUint64(body[at+8:], target+offset)
		tags = append(tags, pageSize+at)
		return nil
	}
	switch o.Name {
	case "QUSEXRGOBJ":
		if o.Type != 0x1913 || be.Uint32(body) != 0xd0 || be.Uint32(body[4:]) != 4 || be.Uint64(body[0xd8:]) != o.Sections[0].Address+0x1900 {
			return nil, nil, fmt.Errorf("ibmi save: invalid RS540 registry pointer table")
		}
		for i, name := range registry {
			at := 0xd0 + i*16
			if be.Uint64(body[at:]) != 0 {
				return nil, nil, fmt.Errorf("ibmi save: invalid registration object pointer")
			}
			if err := bind(at, spaces[name], 0x1900); err != nil {
				return nil, nil, err
			}
		}
	case "QUSAVL0", "QUSEXP0", "QUSEPG0":
		if o.Type != 0x1953 || be.Uint64(body) != 1<<63 || be.Uint64(body[8:]) != o.Sections[0].Address+pageSize || be.Uint32(body[0x100:]) != 1 || textIdentifier(body[0x10c:0x114]) != o.Name[:len(o.Name)-1] {
			return nil, nil, fmt.Errorf("ibmi save: invalid RS540 registry secondary space")
		}
		if err := bind(0, installed, pageSize); err != nil {
			return nil, nil, err
		}
		if o.Name != "QUSEXP0" {
			break
		}
		end := int(be.Uint32(body[0x104:]))
		if end < 0x410 || end > len(body) || (end-0x410)%0xb0 != 0 {
			return nil, nil, fmt.Errorf("ibmi save: invalid RS540 exit-point record span")
		}
		for pos := 0x410; pos < end; pos += 0xb0 {
			rec := body[pos : pos+0xb0]
			for i := range 2 {
				p := 0x40 + i*16
				label := 0x60 + i*28
				name := textIdentifier(rec[label : label+10])
				if name == "*NONE" && bytes.Equal(rec[p:p+16], bytes.Repeat([]byte{0x40}, 16)) {
					continue
				}
				if textIdentifier(rec[label+10:label+20]) != "QSYS" || be.Uint64(rec[p:])&0x0000ffffffffffff != 0x800000000000 {
					return nil, nil, fmt.Errorf("ibmi save: unsupported exit-point program binding %q", name)
				}
				if err := bind(pos+p, programs[name], 0x210); err != nil {
					return nil, nil, err
				}
			}
		}
	default:
		return nil, nil, fmt.Errorf("ibmi save: unsupported RS540 registry object %q", o.Name)
	}
	return data, tags, nil
}
