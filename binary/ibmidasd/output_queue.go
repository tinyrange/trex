package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

// OutputQueue constructs a local RS540 output queue from its 0e02 catalog
// attributes. The index initially contains only the FA control record.
func OutputQueue(name, a []byte, address, space, owner, library, created, updated uint64) (storage.Reader, storage.Reader, error) {
	be := binary.BigEndian
	if len(name) != 30 || len(a) != 0x17a4 || be.Uint16(a) != 0xff1c ||
		be.Uint16(a[2:]) != 0x3810 || !bytes.Equal(a[4:9], []byte{0xd5, 0xe8, 0, 0, 0xc6}) || (a[9] != 0xd6 && a[9] != 0xc4) ||
		a[0x205] > 1 {
		return nil, nil, fmt.Errorf("ibmi output queue: unsupported RS540 local queue attributes")
	}
	primary, header, err := pairedIndex(indexLayout{address: address, space: space, owner: owner, library: library, created: created, updated: updated,
		name: name, typ: 0xe02, public: be.Uint16(a[2:]), capacity: 5, spacePages: 2, attributes: 0x60, description: 0x3400009000300000, treeFlags: 0x0c}, 1, emptyOutputQueueNode())
	if err != nil {
		return nil, nil, err
	}
	body := make([]byte, PageBytes)
	// The installed character fields have wider slots than their save fields.
	padded := func(dst []byte, src []byte) { copy(dst, bytes.Repeat([]byte{0x40}, len(dst))); copy(dst, src) }
	padded(body[:24], a[10:30])
	body[0x3d] = a[0x205]
	copy(body[0xb8:0x138], a[0x28c:0x30c])
	body[0x1b9] = 0x0a
	if a[9] == 0xd6 {
		body[0x1b9] |= 1
	}
	copy(body[0x1bc:0x1c0], a[0x179c:0x17a0])
	padded(body[0x1e0:0x2e0], a[10:30])
	padded(body[0x2e0:0x3df], a[0x184:0x204])
	copy(body[0x3df:0x3f3], a[0x206:0x21a]) // message queue and library
	body[0x3f7] = a[0x21c]
	copy(body[0x3f8:0x400], a[0x21d:0x225])
	body[0x400] = a[0x227]
	padded(body[0x401:0x415], a[0x228:0x237]) // printer model
	copy(body[0x415:0x429], a[0x237:0x24b])
	body[0x441] = a[0x3fc]
	if a[0x205] != 0 {
		copy(body[0x444:0x44e], a[10:20])
	}
	copy(body[0x46c:0x4b2], a[0x3b6:0x3fc])
	be.PutUint32(body[0x4c8:], 1)
	associated, err := storage.Compose(storage.Range{Source: header, Length: PageBytes}, storage.Range{Source: bytes.NewReader(body), Length: PageBytes})
	return primary, associated, err
}

// The initial 144-byte index record has 16 bytes of pointer tags. LIC keeps
// its text contiguous. The second decision contributes a 32-byte prefix
// and its left terminal contributes the remaining 128 bytes.
func emptyOutputQueueNode() []byte {
	const data = 8 + 6
	const split = data + 160
	const end = split + 9
	page := make([]byte, PageBytes)
	be := binary.BigEndian
	page[0], page[3] = 0x97, 0xcc
	be.PutUint16(page[1:], 8)
	be.PutUint16(page[4:], PageBytes-end)
	be.PutUint16(page[6:], PageBytes+end)
	page[8], page[11] = 0x80, 0x60
	be.PutUint16(page[9:], split)
	page[data] = 0xfa
	page[split], page[split+3], page[split+6] = 127, 0x60, 31
	be.PutUint16(page[split+1:], PageBytes+data+32)
	be.PutUint16(page[split+7:], PageBytes+data)
	return page
}
