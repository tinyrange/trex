package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

// JournalReceiverIndex builds the 0ea6 object-name index of a distribution receiver.
// A newly active receiver starts with the active and detached subjects and
// registers each additional subject exactly once. Every 25-byte row has an 18-byte key identifying
// the journal subject and its first sequence. The content fits one radix block.
func JournalReceiverIndex(name []byte, rows [][]byte, index, space, owner, library, created, updated uint64, active bool) (storage.Reader, storage.Reader, error) {
	if len(name) != 30 || len(rows) == 0 || (active && len(rows) < 2) || len(rows) > (PageBytes-0x1e0)/64 {
		return nil, nil, fmt.Errorf("ibmi receiver index: invalid name or subject count")
	}
	records := make([]radixRecord, len(rows))
	for i, row := range rows {
		if len(row) != 25 {
			return nil, nil, fmt.Errorf("ibmi receiver index: invalid subject row %d", i)
		}
		records[i] = radixRecord{key: row[:18], data: row}
	}
	root, err := singleRadix4Block(records, profileBlockBytes)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	count := uint64(len(records))
	header, err := indexObjectHeader(indexLayout{address: index, space: space, owner: owner, library: library,
		created: created, updated: updated, name: name, typ: 0xea6, public: 0xff1c,
		capacity: 5, spacePages: 6, attributes: 0xe0, description: 0x2e00001900120000}, len(rows))
	if err != nil {
		return nil, nil, err
	}
	header[0x12], header[0x42], header[0xc9] = 1, 0, 1
	be.PutUint16(header[0x4e:], 0x4900)
	be.PutUint64(header[0x110:], 2<<32)
	if active {
		be.PutUint64(header[0x110:], (count-2)<<32)
	}
	data := make([]byte, 5*PageBytes)
	copy(data, header)
	control := data[0x400:]
	initializeMachineIndex0402(control, index)
	for _, offset := range []int{0x10, 0x18, 0x58} {
		be.PutUint64(control[offset:], count)
	}
	be.PutUint64(control[0x30:], 1<<40)
	be.PutUint64(control[0x38:], 0x200000000000)
	be.PutUint16(control[0x40:], 0x0c60)
	be.PutUint16(control[0x48:], 0x900b)
	be.PutUint64(control[0xa0:], 0x800)
	be.PutUint64(control[0xa8:], 25)
	be.PutUint64(control[0xc0:], 1)
	if active {
		be.PutUint64(control[0xe8:], 2)
	}
	be.PutUint64(control[0xf0:], count*2)
	control[0x130] = 9
	copy(data[2*PageBytes:], root)
	be.PutUint64(data[4*PageBytes:], index|0x1a)

	aux := make([]byte, 6*PageBytes)
	be.PutUint64(aux, 0x0002003003800090)
	be.PutUint64(aux[8:], index)
	be.PutUint16(aux[16:], 1)
	be.PutUint64(aux[24:], space+PageBytes)
	be.PutUint64(aux[PageBytes:], 0x100)
	return bytes.NewReader(data), bytes.NewReader(aux), nil
}
