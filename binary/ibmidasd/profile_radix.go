package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

const (
	profileBlockBytes = 2 * PageBytes
	profileNodeStart  = 128
	profileOffsetMask = (1 << 19) - 1
)

// ProfileIndexNodes encodes the 16-byte records of an RS540 format-0402
// profile index. The first 8192 bytes belong at page 2 in the index segment.
// Subsequent blocks start at page 2 of the growth segment (table entry 1).
// Both the 000a and the 001b control use this layout.
func ProfileIndexNodes(rows [][]byte) (storage.Reader, error) {
	if len(rows) == 0 || len(rows) > 1<<18 {
		return nil, fmt.Errorf("ibmi profile index: expected 1 to 262144 records")
	}
	records := make([]radixRecord, len(rows))
	for i, row := range rows {
		if len(row) != 16 || row[0] < 1 || row[0] > 3 {
			return nil, fmt.Errorf("ibmi profile index: invalid record %d", i)
		}
		records[i] = radixRecord{key: row, data: row}
	}
	return growthRadixNodes(records, profileBlockBytes)
}

// growthRadixNodes builds a format-0402 root followed by blocks for
// segment-table entry one. The terminal includes any data following its key.
func growthRadixNodes(records []radixRecord, blockBytes int) (storage.Reader, error) {
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	root, err := planRadix(records, 0, 4, false)
	if err != nil {
		return nil, err
	}
	if root.terminal {
		// A one-record profile index still tests the low class bit.
		side := records[0].key[0] & 1
		child := root
		root = &radixBranch{bit: 7, size: 8 + child.size}
		root.children[side] = child
	}
	b := profileRadixBuilder{}
	block := b.newBlock(0, blockBytes)
	if err := b.node(block, 0, 0, 0, 0, root, root.size > blockBytes-profileNodeStart); err != nil {
		return nil, err
	}
	result := make([]byte, 0, len(b.blocks)*blockBytes)
	for _, p := range b.blocks {
		be := binary.BigEndian
		be.PutUint32(p.data[8:], uint32(p.base+p.next)&profileOffsetMask)
		free := uint32(p.text - p.next)
		be.PutUint32(p.data[12:], free)
		be.PutUint32(p.data[16:], free)
		result = append(result, p.data[:]...)
	}
	return bytes.NewReader(result), nil
}

type profileRadixBlock struct {
	data             []byte
	base, next, text int
}

type profileRadixBuilder struct {
	blocks []*profileRadixBlock
}

func (b *profileRadixBuilder) newBlock(side, size int) *profileRadixBlock {
	n := len(b.blocks)
	p := &profileRadixBlock{data: make([]byte, size), base: n * size, next: profileNodeStart, text: size}
	if n == 0 {
		p.base = size
		binary.BigEndian.PutUint32(p.data[4:], 0x4cc40000)
	} else {
		binary.BigEndian.PutUint32(p.data[4:], 0x45540000|uint32(side))
		binary.BigEndian.PutUint32(p.data[0x28:], 1)
		binary.BigEndian.PutUint32(p.data[0x2c:], 0x10000)
	}
	// A freshly written block has generation one. Its children record
	// the same parent generation alongside their ancestor references.
	binary.BigEndian.PutUint32(p.data[0x24:], 1)
	b.blocks = append(b.blocks, p)
	return p
}

func (p *profileRadixBlock) putText(at int, text []byte) error {
	if len(text) == 0 || len(text) > 256 || p.text-len(text) < p.next {
		return fmt.Errorf("ibmi profile index: text exceeds block capacity")
	}
	p.text -= len(text)
	copy(p.data[p.text:], text)
	descriptor := uint32(len(text)-1)<<21 | uint32(p.base+p.text)&profileOffsetMask
	binary.BigEndian.PutUint32(p.data[at:], descriptor)
	return nil
}

func (b *profileRadixBuilder) node(p *profileRadixBlock, at, prev, grand, side int, n *radixBranch, route bool) error {
	be := binary.BigEndian
	if n == nil {
		be.PutUint32(p.data[at:], 0x60000000)
		return nil
	}
	if route && at != 0 && !n.terminal && n.size <= len(p.data)-profileNodeStart {
		if len(b.blocks) > 2047 {
			return fmt.Errorf("ibmi profile index: growth segment full")
		}
		child := b.newBlock(side, len(p.data))
		be.PutUint32(p.data[at:], 0xe0001000|uint32(child.base/PageBytes))
		be.PutUint32(child.data[0x20:], be.Uint32(p.data[0x24:]))
		be.PutUint16(p.data[0x30:], be.Uint16(p.data[0x30:])+1)
		be.PutUint32(child.data[0x14:], uint32(p.base+grand))
		be.PutUint32(child.data[0x1c:], uint32(p.base+prev))
		return b.node(child, 0, 0, 0, side, n, false)
	}
	if n.terminal {
		return p.putText(at, n.text)
	}
	pair := p.next
	p.next += 8
	op := uint32(0x80 | side<<4 | n.bit<<1)
	if len(n.text) > 0 {
		p.next += 4
		op |= 0x20
	}
	if p.next > p.text {
		return fmt.Errorf("ibmi profile index: node storage full")
	}
	be.PutUint32(p.data[at:], op<<24|uint32(prev^pair))
	if len(n.text) > 0 {
		if err := p.putText(pair+8, n.text); err != nil {
			return err
		}
	}
	if err := b.node(p, pair, at, prev, 0, n.children[0], route); err != nil {
		return err
	}
	return b.node(p, pair+4, at, prev, 1, n.children[1], route)
}

// PopulateProfileIndex installs ownership and authority records in a newly
// initialized RS540 profile index. The base segment has five pages. Larger
// trees use a second segment with a header and a spare pair for later inserts.
func PopulateProfileIndex(empty storage.Reader, growthBase uint64, rows [][]byte) (base, growth storage.Reader, err error) {
	if empty == nil || empty.Size() != 5*PageBytes {
		return nil, nil, fmt.Errorf("ibmi profile index: expected a five-page base")
	}
	data := make([]byte, empty.Size())
	if _, err := readFullAt(empty, data, 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	ctrl := data[0x200:]
	role := be.Uint16(data)
	owner := be.Uint64(data[8:])
	addr := be.Uint64(ctrl[0x80:]) - 2*PageBytes
	if (role != 0xa && role != 0x1b) || owner == 0 || addr == 0 || (addr|owner)&0xffffff != 0 ||
		be.Uint32(ctrl[4:]) != 0xf9f90402 || be.Uint64(ctrl[0x18:]) != 0 || be.Uint64(ctrl[0x20:]) != 5 ||
		be.Uint64(ctrl[0xd0:]) != addr+4*PageBytes || be.Uint64(ctrl[0xd8:]) != 1 {
		return nil, nil, fmt.Errorf("ibmi profile index: invalid empty control")
	}
	if len(rows) == 0 {
		return empty, bytes.NewReader(nil), nil
	}
	nodes, err := ProfileIndexNodes(rows)
	if err != nil {
		return nil, nil, err
	}
	blocks := uint64(nodes.Size() / profileBlockBytes)
	if _, err := readFullAt(nodes, data[2*PageBytes:4*PageBytes], 0); err != nil {
		return nil, nil, err
	}
	count := uint64(len(rows))
	for _, pos := range []int{0x10, 0x18, 0x58} {
		be.PutUint64(ctrl[pos:], count)
	}
	be.PutUint64(ctrl[0x38:], 0x200000000000)
	be.PutUint64(ctrl[0xa8:], 16)
	be.PutUint64(ctrl[0xc0:], blocks)
	be.PutUint64(ctrl[0x130:], 0x0100000000000000)
	growth = bytes.NewReader(nil)
	if blocks == 1 {
		be.PutUint64(ctrl[0xe8:], 2)
		be.PutUint64(ctrl[0xf0:], 2)
		be.PutUint64(ctrl[0x130:], 0x0900000000000000)
		return bytes.NewReader(data), growth, nil
	}
	if growthBase == 0 || growthBase&0xffffff != 0 || growthBase == addr || growthBase == owner {
		return nil, nil, fmt.Errorf("ibmi profile index: invalid growth segment")
	}
	// Block zero is the root in the base. Children start at offset 8192
	// in the growth segment, immediately after its two-page header area.
	body, err := indexGrowthSegment(nodes, owner, 0x03b000a4, profileBlockBytes)
	if err != nil {
		return nil, nil, err
	}
	pages := uint64(len(body) / PageBytes)
	table := data[4*PageBytes:]
	growthType := uint64(0x1e)
	if role == 0x1b {
		be.PutUint64(table, addr)
		growthType = 0x1a
	}
	be.PutUint64(table[8:], growthBase|growthType)
	be.PutUint64(ctrl[0x20:], 5+pages)
	be.PutUint64(ctrl[0x88:], growthBase+blocks*profileBlockBytes)
	be.PutUint64(ctrl[0x90:], 2*PageBytes)
	be.PutUint64(ctrl[0xd8:], 2)
	return bytes.NewReader(data), bytes.NewReader(body), nil
}

func indexGrowthSegment(nodes storage.Reader, owner uint64, format uint32, blockBytes int) ([]byte, error) {
	blocks := int(nodes.Size()) / blockBytes
	pages := (blocks + 1) * (blockBytes / PageBytes)
	if blocks < 2 || pages > 4096 {
		return nil, fmt.Errorf("ibmi radix index: invalid growth block count %d", blocks)
	}
	be := binary.BigEndian
	body := make([]byte, pages*PageBytes)
	be.PutUint16(body, 0x1c)
	be.PutUint16(body[2:], uint16(pages*8))
	be.PutUint32(body[4:], format)
	be.PutUint64(body[8:], owner)
	be.PutUint32(body[0x10:], 0x00010000|uint32(blockBytes/PageBytes-1)<<8)
	be.PutUint32(body[0x28:], 1)
	be.PutUint64(body[0x40:], 0x04d8c78100ffffff)
	body[0x50] = 0x80
	_, err := readFullAt(nodes, body[blockBytes:blocks*blockBytes], int64(blockBytes))
	return body, err
}

// singleRadix4Block builds a format-0402 root without growth segments.
// Its text offsets are relative to the segment, with the root at size.
func singleRadix4Block(records []radixRecord, size int) ([]byte, error) {
	if len(records) == 0 || size < profileNodeStart || size > 1<<18 || size&(size-1) != 0 {
		return nil, fmt.Errorf("ibmi radix index: invalid single-block dimensions")
	}
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	root, err := planRadix(records, 0, 4, false)
	if err != nil {
		return nil, err
	}
	if root.terminal {
		row := root
		root = &radixBranch{bit: 7}
		root.children[records[0].key[0]&1] = row
	}
	builder := profileRadixBuilder{}
	block := builder.newBlock(0, size)
	if err := builder.node(block, 0, 0, 0, 0, root, false); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	count := uint64(len(records))
	be.PutUint32(block.data[8:], uint32(block.base+block.next))
	be.PutUint32(block.data[12:], uint32(block.text-block.next))
	be.PutUint32(block.data[16:], uint32(block.text-block.next))
	be.PutUint32(block.data[0x24:], uint32(2*count-1))
	return block.data, nil
}
