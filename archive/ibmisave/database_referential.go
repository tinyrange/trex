package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// A foreign-key relationship is enrolled in both members' type-0020
// controls. The two records agree on the relationship identity and the
// child/parent index and storage handles, regardless of which end owns them.
type foreignRelation struct {
	child, parent string
	name          []byte
	stamp         uint64
}

func (f DatabaseFile) foreignRelations() ([]foreignRelation, error) {
	if f.Description == nil || f.Description.Size() < 0x420 || f.Description.Size() > 1<<20 {
		return nil, fmt.Errorf("ibmi save: invalid constraint file %s", f.Name)
	}
	d, err := star.ReadAll(f.Description)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	off := int(be.Uint32(d[0xc5:]))
	if off < 0x420 || off > len(d)-128 {
		return nil, fmt.Errorf("ibmi save: missing constraint group for %s", f.Name)
	}
	group := d[off:]
	kinds, err := sqlConstraintKinds(group)
	if err != nil {
		return nil, err
	}
	var refs []foreignRelation
	pos := 128
	for _, kind := range kinds {
		size := int(be.Uint32(group[pos:]))
		entry := group[pos : pos+size]
		pos += size
		if kind == 0xd7c9 {
			continue
		} // primary key
		if kind != 0xc6c9 || size < 0x180 || be.Uint32(entry[4:]) != 0xc6c9d5c5 || entry[8] != 0xc5 || !bytes.Equal(entry[0xc0:0xc4], []byte{0xc3, 0xd5, 0xd5, 0xd9}) {
			return nil, fmt.Errorf("ibmi save: unsupported referential action for %s", f.Name)
		}
		names := int(be.Uint32(entry[9:]))
		if names < 0xc8 || names > size-0x4a {
			return nil, fmt.Errorf("ibmi save: invalid constraint name offset")
		}
		n := int(be.Uint32(entry[names+8:]))
		if be.Uint32(entry[names:]) != uint32(size-names) || be.Uint32(entry[names+4:]) != 10 || n < 1 || n > 64 || n > size-names-0x4a || textIdentifier(entry[0x8a:0x94]) != f.Library {
			return nil, fmt.Errorf("ibmi save: invalid foreign-key name or parent library")
		}
		refs = append(refs, foreignRelation{child: f.Name, parent: textIdentifier(entry[0x80:0x8a]), stamp: be.Uint64(entry[13:]), name: entry[names+0x4a : names+0x4a+n]})
	}
	return refs, nil
}
