package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/tinyrange/trex/storage"
)

// FixRecord holds a 104-byte V5R4 fix index row and its optional counted
// definition. Rows arrive in product load installation order.
type FixRecord struct {
	Row, Definition []byte
}

// LibraryFixIndex constructs the internal 0e91 object referenced by a
// library's fourth associated-space entry. Its auxiliary heap keeps a
// doubly linked free list and a preceding-block pointer on every block.
func LibraryFixIndex(name, level []byte, address, space, owner, tod uint64, fixes []FixRecord) (storage.Reader, storage.Reader, error) {
	const firstBlock, allocatedHead, firstData = 0x50, 0x61, 0x6a
	if len(name) != 30 || len(level) != 10 || len(fixes) == 0 || len(fixes) > 100000 {
		return nil, nil, fmt.Errorf("ibmi PTF: invalid fix index attributes")
	}
	be := binary.BigEndian
	heap := make([]byte, firstData)
	be.PutUint32(heap, 0x30)
	be.PutUint32(heap[4:], uint32(len(fixes)))
	copy(heap[8:], level)
	copy(heap[32:], []byte{0xf0, 0xf1})
	be.PutUint64(heap[0x30:], 0x800000000000)
	be.PutUint64(heap[0x38:], address+0xeff)
	be.PutUint32(heap[0x40:], firstBlock)
	heap[firstBlock], heap[allocatedHead] = 0xc6, 0xc1
	be.PutUint32(heap[allocatedHead+5:], firstBlock)
	previous := allocatedHead
	// The first arena has a 48-byte prefix and 5000 bytes of heap.
	// RS540 extends it in 2 KiB increments and keeps small remainders
	// in the allocated block. The live definition has its own length.
	end := 48 + 5000
	const minimumRemainder = 256 + 17 + 9
	entries := make([]radixRecord, 0, len(fixes))
	for _, fix := range fixes {
		if len(fix.Row) != 104 {
			return nil, nil, fmt.Errorf("ibmi PTF: invalid fix row width")
		}
		row := bytes.Clone(fix.Row)
		if len(fix.Definition) > 0 {
			if len(fix.Definition) < 4 || uint32(len(fix.Definition)) != be.Uint32(fix.Definition) || len(heap)+len(fix.Definition) > 1<<24-3*PageBytes {
				return nil, nil, fmt.Errorf("ibmi PTF: invalid fix definition length")
			}
			start := len(heap)
			length := 9 + len(fix.Definition)
			for end < start+length {
				end += 2048
			}
			if end-start-length < minimumRemainder {
				length = end - start
			}
			heap = append(heap, 0xc1)
			heap = be.AppendUint32(heap, uint32(length))
			heap = be.AppendUint32(heap, uint32(previous))
			be.PutUint32(row[93:], uint32(len(heap)))
			heap = append(heap, fix.Definition...)
			heap = append(heap, make([]byte, start+length-len(heap))...)
			previous = start
		} else if be.Uint32(row[93:]) != 0 {
			return nil, nil, fmt.Errorf("ibmi PTF: missing referenced fix definition")
		}
		entries = append(entries, radixRecord{key: row[:30], data: row})
	}
	free := len(heap)
	if free+17 > end {
		end += 2048
	}
	be.PutUint32(heap[0x44:], uint32(end-48))
	be.PutUint32(heap[0x48:], uint32(end-48))
	for _, offset := range []int{0x4c, firstBlock + 9, firstBlock + 13} {
		be.PutUint32(heap[offset:], uint32(free))
	}
	heap = append(heap, make([]byte, end-free)...)
	heap[free] = 0xc6
	for offset, value := range map[int]int{1: end - free, 5: previous, 9: firstBlock, 13: firstBlock} {
		be.PutUint32(heap[free+offset:], uint32(value))
	}
	slices.SortFunc(entries, func(a, b radixRecord) int { return bytes.Compare(a.key, b.key) })
	tree, err := planRadix(entries, 0, 3, len(entries) == 1)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := encodeRadix(1, 4096, tree)
	if err != nil {
		return nil, nil, err
	}
	used := len(nodes) / PageBytes
	capacity := min(4096, used+8)
	spacePages := 1 + (end+PageBytes-1)/PageBytes
	layout := indexLayout{address: address, space: space, owner: owner, name: name, created: tod, updated: tod,
		typ: 0xe91, public: 0x40, attributes: 0xe0, description: 0x24000068001e0000, treeFlags: 0xc8, capacity: capacity, spacePages: spacePages}
	h, err := indexObjectHeader(layout, len(entries))
	if err != nil {
		return nil, nil, err
	}
	clear(h[0x110:0x118])
	control := machineIndexControl(address, capacity, len(entries), used)
	control[0x40] = layout.treeFlags
	be.PutUint64(control[0xf0:], 0x04d8c78100ffffff)
	copy(h[0x400:], control)
	primary := make([]byte, capacity*PageBytes)
	copy(primary, h)
	copy(primary[PageBytes:], nodes)
	aux := make([]byte, spacePages*PageBytes)
	be.PutUint16(aux, 2)
	be.PutUint16(aux[2:], uint16(spacePages*8))
	be.PutUint32(aux[4:], 0x03800090)
	be.PutUint64(aux[8:], address)
	be.PutUint16(aux[16:], 1)
	be.PutUint64(aux[24:], space+PageBytes)
	copy(aux[PageBytes:], heap)
	return bytes.NewReader(primary), bytes.NewReader(aux), nil
}
