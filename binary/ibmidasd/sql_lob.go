package ibmidasd

import (
	"encoding/binary"
	"fmt"
)

// EmptySQLLOBAllocator constructs the V5R4 descriptor page and its free-slot
// index. An empty descriptor is twelve zero bytes. The two-byte page offset
// breaks ties between identical descriptors in the index.
func EmptySQLLOBAllocator(storage, index uint64) (table, access []byte, err error) {
	if storage == 0 || index == 0 || storage == index || (storage|index)&0xffffff != 0 {
		return nil, nil, fmt.Errorf("ibmi SQL LOB allocator: invalid segment placement")
	}
	const start = 32
	const descriptor = 12
	const root = 4 * PageBytes
	be := binary.BigEndian
	segment := func(kind uint16, pages int) []byte {
		buf := make([]byte, pages*PageBytes)
		be.PutUint16(buf, kind)
		be.PutUint16(buf[2:], uint16(pages*8))
		be.PutUint32(buf[4:], 0x039400a4)
		be.PutUint64(buf[8:], storage)
		be.PutUint16(buf[16:], 1)
		return buf
	}
	table, access = segment(0x14, 1), segment(0x15, 8)
	access[18] = 3
	records := make([]radixRecord, (PageBytes-start)/descriptor)
	for i := range records {
		k := make([]byte, descriptor+2)
		be.PutUint16(k[descriptor:], uint16(start+i*descriptor))
		records[i] = radixRecord{k, k}
	}
	tree, err := planRadix(records, 0, 3, false)
	if err != nil {
		return nil, nil, err
	}
	// LIC installs a permanent binary root above the sorted records. Its
	// first decision tests bit seven of the first byte of the descriptor.
	tree = &radixBranch{bit: 7, children: [2]*radixBranch{tree, nil}}
	page := &radixPage{number: root / PageBytes, next: 8, data: access[root:]}
	page.data[3] = 0xcc
	b := radixBuilder{}
	if err := b.node(page, 0, 0, 0, 0, tree, false); err != nil {
		return nil, nil, err
	}
	be.PutUint16(page.data[4:], uint16(len(page.data)-page.next))
	be.PutUint16(page.data[6:], uint16(root+page.next))
	h := access[0x200:root]
	be.PutUint64(h, 0xeaea0401)
	be.PutUint64(h[8:], 0xd4c1c3c8c9d5c4e7)
	be.PutUint64(h[0x10:], uint64(len(records)))
	be.PutUint64(h[0x18:], uint64(len(records)))
	be.PutUint64(h[0x20:], uint64(len(access)/PageBytes))
	be.PutUint64(h[0x28:], 1)
	be.PutUint64(h[0x30:], 0x40000000)
	be.PutUint64(h[0x38:], 0x400000000000)
	be.PutUint64(h[0x40:], 0x0880000000000000)
	be.PutUint64(h[0x48:], 0x901b000000000000)
	be.PutUint64(h[0x80:], index+root)
	be.PutUint64(h[0x88:], 1)
	be.PutUint64(h[0x90:], 0x8800000000000000)
	be.PutUint64(h[0x98:], 1)
	be.PutUint64(h[0xa0:], 0x80000000000)
	be.PutUint64(h[0xa8:], index+uint64(len(access)))
	be.PutUint64(h[0xd8:], 0x20003c00)
	be.PutUint64(h[0xe0:], 0x38d0001)
	be.PutUint64(h[0xf0:], 0x04d8c78100ffffff)
	be.PutUint64(h[0x100:], 1<<63)
	be.PutUint64(h[0x2c0:], index)
	return table, access, nil
}
