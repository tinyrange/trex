package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

// ProfileTable builds the generated RS540 QSYUPTBL 0ec5 index. Its
// 17-byte keys are part of the 512-byte records. Each record carries
// another 16 bytes of pointer tags in the radix text.
func ProfileTable(address, space, owner, library, created, updated uint64, rows [][]byte) (storage.Reader, storage.Reader, error) {
	const capacity = 17
	if len(rows) == 0 || len(rows) > 64 {
		return nil, nil, fmt.Errorf("ibmi profile table: invalid initial record count")
	}
	records := make([]radixRecord, len(rows))
	for i, r := range rows {
		if len(r) != 528 {
			return nil, nil, fmt.Errorf("ibmi profile table: invalid record size at %d", i)
		}
		records[i] = radixRecord{key: r[:17], data: r}
	}
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	tree, err := planRadix(records, 0, 3, false)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := encodeRadix(1, capacity, tree)
	if err != nil {
		return nil, nil, err
	}
	return pairedIndex(indexLayout{
		address: address, space: space, owner: owner, library: library, created: created, updated: updated,
		name: []byte{0xd8, 0xe2, 0xe8, 0xe4, 0xd7, 0xe3, 0xc2, 0xd3}, typ: 0x0ec5, capacity: capacity, spacePages: 2,
		public: 0x0040, attributes: 0xe0, description: 0x7400020000110000, treeFlags: 0x8c,
	}, len(rows), nodes)
}

type indexLayout struct {
	address, space, owner, library, created, updated uint64
	name                                             []byte
	typ, public                                      uint16
	capacity, spacePages                             int
	attributes, treeFlags                            byte
	description                                      uint64
}

// JobQueue initializes the empty 0e01 queue described by a distribution
// catalog. The FA09 index record exists even before any jobs are enqueued.
func JobQueue(rawName []byte, public uint16, address, space, owner, library, created, updated uint64) (storage.Reader, storage.Reader, error) {
	if len(rawName) != 30 || (public != 0x0040 && public != 0x3810) {
		return nil, nil, fmt.Errorf("ibmi job queue: invalid name or unsupported public authority")
	}
	row := make([]byte, 48)
	row[0], row[1] = 0xfa, 0x09
	child := &radixBranch{text: row, terminal: true, size: len(row)}
	root := &radixBranch{bit: 7, children: [2]*radixBranch{child, nil}, size: 6 + child.size}
	nodes, err := encodeRadix(1, 5, root)
	if err != nil {
		return nil, nil, err
	}
	attr := byte(0x20)
	if public == 0x3810 {
		attr = 0x60
	}
	return pairedIndex(indexLayout{address: address, space: space, owner: owner, library: library, created: created, updated: updated,
		name: rawName, typ: 0x0e01, public: public, capacity: 5, spacePages: 1, description: 0x2400003000200000, attributes: attr, treeFlags: 0x0d}, 1, nodes)
}

func indexObjectHeader(layout indexLayout, count int) ([]byte, error) {
	address, space, owner, library := layout.address, layout.space, layout.owner, layout.library
	capacity := layout.capacity
	segments := []uint64{address, owner}
	// A library's internal fix index has no containing name context.
	if layout.typ != 0x0e91 || library != 0 {
		segments = append(segments, library)
	}
	if layout.spacePages > 0 {
		segments = append(segments, space)
	}
	bases := map[uint64]bool{}
	for _, v := range segments {
		if v == 0 || v&0xffffff != 0 || bases[v] {
			return nil, fmt.Errorf("ibmi index: invalid segment binding")
		}
		bases[v] = true
	}
	primary := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint16(primary, 1)
	be.PutUint16(primary[2:], uint16(capacity*8))
	be.PutUint32(primary[4:], 0x039000b4)
	be.PutUint64(primary[8:], address)
	be.PutUint16(primary[16:], 1)
	be.PutUint64(primary[24:], 0x80200000ff000000)
	be.PutUint16(primary[32:], 0x8100)
	be.PutUint16(primary[34:], layout.typ)
	copy(primary[36:66], bytes.Repeat([]byte{0x40}, 30))
	copy(primary[36:66], layout.name)
	if layout.spacePages > 0 {
		be.PutUint64(primary[24:], space+PageBytes)
		be.PutUint16(primary[66:], 0x8000)
		be.PutUint32(primary[0x44:], uint32(layout.spacePages-1)*PageBytes)
	}
	be.PutUint32(primary[0x48:], uint32((capacity+layout.spacePages)*8))
	be.PutUint32(primary[0x4c:], uint32(layout.public)<<16|0x4050)
	be.PutUint64(primary[0x50:], layout.created)
	be.PutUint64(primary[0x58:], owner)
	be.PutUint64(primary[0x68:], library)
	be.PutUint64(primary[0x70:], address)
	be.PutUint16(primary[0x78:], 2)
	be.PutUint64(primary[0x80:], layout.updated)
	be.PutUint64(primary[0xa0:], 0x0000ff1c00000001)
	primary[0xc8] = layout.attributes
	if layout.typ == 0xe02 {
		primary[0xc9] = 1
	}
	be.PutUint16(primary[0xf0:], 1)
	be.PutUint64(primary[0x100:], layout.description)
	be.PutUint32(primary[0x108:], uint32(count))
	be.PutUint32(primary[0x114:], uint32(count-1))
	primary[0x118] = 0xc0
	be.PutUint64(primary[0x120:], address+0x400)
	if layout.typ == 0xec5 {
		be.PutUint32(primary[0x12c:], 0x80000000)
	}
	return primary, nil
}

func indexPrimary(layout indexLayout, count int, nodes []byte) (storage.Reader, error) {
	primary, err := indexObjectHeader(layout, count)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	control := machineIndexControl(layout.address, layout.capacity, count, len(nodes)/PageBytes)
	control[0x40] = layout.treeFlags
	be.PutUint64(control[0xf0:], 0x04d8c78100ffffff)
	copy(primary[0x400:], control)
	return storage.Compose(storage.Range{Source: bytes.NewReader(primary), Length: PageBytes}, storage.Range{Source: bytes.NewReader(nodes), Length: int64(len(nodes))})
}

func pairedIndex(layout indexLayout, count int, nodes []byte) (storage.Reader, storage.Reader, error) {
	main, err := indexPrimary(layout, count, nodes)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	aux := make([]byte, PageBytes)
	be.PutUint16(aux, 2)
	be.PutUint16(aux[2:], uint16(layout.spacePages*8))
	be.PutUint32(aux[4:], 0x03800090)
	if layout.typ == 0xec5 {
		be.PutUint32(aux[4:], 0x038000b0)
	}
	be.PutUint64(aux[8:], layout.address)
	be.PutUint16(aux[16:], 1)
	be.PutUint64(aux[24:], layout.space+PageBytes)
	return main, bytes.NewReader(aux), nil
}
