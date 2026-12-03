package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

func initializeMachineIndex0402(control []byte, base uint64) {
	be := binary.BigEndian
	be.PutUint32(control[4:], 0xf9f90402)
	be.PutUint64(control[8:], 0xd4c1c3c8c9d5c4e7) // MACHINDX
	be.PutUint64(control[0x20:], 5)
	be.PutUint64(control[0x28:], 1)
	be.PutUint64(control[0x80:], base+2*PageBytes)
	be.PutUint64(control[0xa0:], 0x10)
	be.PutUint64(control[0xd0:], base+4*PageBytes)
	be.PutUint64(control[0xd8:], 1)
	be.PutUint64(control[0x100:], 0x0000005100000fbe)
	be.PutUint64(control[0x108:], 0x00001d8800001b90)
	be.PutUint64(control[0x110:], 12)
	be.PutUint64(control[0x118:], 0x14f)
	be.PutUint64(control[0x120:], 1)
	for _, offset := range []int{0x500, 0x580, 0x600} {
		be.PutUint64(control[offset:], 0x04d8c78100ffffff)
		control[offset+16] = 0x80
	}
}

// ProfileInsertBuffer builds the 001c backing page shared by the initial
// QSYS profile's two indexes. Rows are pending radix inserts in their
// original order. The initial form contains ownership and grantee records.
func ProfileInsertBuffer(profile uint64, rows [][]byte) (storage.Reader, error) {
	const first, stride = 0x200, 26
	if profile == 0 || profile&0xffffff != 0 || len(rows) > (PageBytes-first-1)/stride {
		return nil, fmt.Errorf("ibmi profile insert buffer: invalid owner or excessive record count")
	}
	b := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint64(b, 0x001c000803b000a4)
	be.PutUint64(b[8:], profile)
	be.PutUint16(b[16:], 1)
	at := first
	for i, row := range rows {
		if len(row) != 16 || (row[0] != 1 && row[0] != 3) {
			return nil, fmt.Errorf("ibmi profile insert buffer: invalid initial record %d", i)
		}
		b[at] = 2
		be.PutUint16(b[at+4:], 16)
		keySize := uint16(7)
		if row[0] == 3 {
			keySize = 13
		}
		be.PutUint16(b[at+8:], keySize)
		copy(b[at+10:], row)
		at += stride
	}
	b[at] = 0xff
	return bytes.NewReader(b), nil
}
