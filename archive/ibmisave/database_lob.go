package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// The V5R4 LOB allocator uses a single segment with an embedded 0401
// machine index. Its root, allocation limit and segment table use absolute
// addresses. The nodes themselves carry offsets into the allocation.
func (o Object) restoreLOBIndex(section int, primary, dest uint64) (storage.Reader, error) {
	data, err := o.RestoreMemberSection(section, primary)
	if err != nil {
		return nil, err
	}
	head := make([]byte, pageSize)
	if _, err = starfile.ReadFullAt(data, head, 0); err != nil {
		return nil, err
	}
	src := o.Sections[section].Address
	be := binary.BigEndian
	size := uint64(data.Size())
	root := be.Uint64(head[0x280:]) - src
	if be.Uint64(head[0x200:]) != 0xeaea0401 || be.Uint64(head[0x208:]) != 0xd4c1c3c8c9d5c4e7 ||
		be.Uint64(head[0x220:]) != size/pageSize || root < pageSize || root >= size || root%pageSize != 0 ||
		be.Uint64(head[0x2a8:]) != src+size || be.Uint64(head[0x4c0:]) != src {
		return nil, fmt.Errorf("ibmi save: invalid large object allocation index")
	}
	be.PutUint64(head[0x280:], dest+root)
	be.PutUint64(head[0x2a8:], dest+size)
	be.PutUint64(head[0x4c0:], dest)
	return storage.Compose(storage.Range{Source: bytes.NewReader(head), Length: pageSize}, storage.Range{Source: data, Offset: pageSize, Length: data.Size() - pageSize})
}
