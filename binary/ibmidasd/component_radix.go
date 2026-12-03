package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sort"
)

// Each RS540 component index entry has an eight-byte lower-bound page address,
// an eight-byte component leaf address, and the generation word at leaf +6.
type componentFence struct {
	key, leaf  uint64
	generation uint16
}

type radixPage struct {
	number int
	next   int
	data   []byte
}

func (p *radixPage) reserve(n int) (int, error) {
	if n < 0 || p.next+n > len(p.data) {
		return 0, fmt.Errorf("ibmi component index: radix page %d is full", p.number)
	}
	at := p.next
	p.next += n
	return at, nil
}

// A text node gives its length minus one and the low 16 bits of its text
// address. The reference and text are within the same 64 KiB address window.
func (p *radixPage) putText(at int, text []byte) error {
	offset, err := p.reserve(len(text))
	if err != nil {
		return err
	}
	p.data[at] = byte(len(text) - 1)
	binary.BigEndian.PutUint16(p.data[at+1:], uint16(p.number*PageBytes+offset))
	copy(p.data[offset:], text)
	return nil
}

// The byte key is a prefix of the complete index record. Remainder bytes
// are returned with a matching terminal but do not participate in ordering.
type radixRecord struct {
	key, data []byte
}

type radixBranch struct {
	text     []byte
	bit      int
	children [2]*radixBranch
	// size excludes the branch's own node, which is reserved
	// together with its sister by their common parent.
	size     int
	terminal bool
}

func planRadix(records []radixRecord, consumed, width int, highRoot bool) (*radixBranch, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if len(records) == 1 && !highRoot {
		text := records[0].data[consumed:]
		if width == 3 && len(text) > 128 {
			return longRadixText(text), nil
		}
		return &radixBranch{text: text, size: len(text), terminal: true}, nil
	}
	first, last := records[0].key, records[len(records)-1].key
	common := consumed
	bit := 0
	if !highRoot {
		for common < len(first) && common < len(last) && first[common] == last[common] {
			common++
		}
		if common == len(first) || common == len(last) {
			return nil, fmt.Errorf("ibmi radix index: duplicate or prefix key")
		}
		bit = bits.LeadingZeros8(first[common] ^ last[common])
	}
	mask := byte(0x80 >> bit)
	mid := sort.Search(len(records), func(i int) bool { return records[i].key[common]&mask != 0 })
	n := &radixBranch{text: first[consumed:common], bit: bit, size: 2 * width}
	if len(n.text) > 0 {
		n.size += width + len(n.text)
	}
	for side, span := range [2][]radixRecord{records[:mid], records[mid:]} {
		child, err := planRadix(span, common, width, false)
		if err != nil {
			return nil, err
		}
		n.children[side] = child
		if child != nil {
			n.size += child.size
		}
	}
	return n, nil
}

// A radix-3 terminal has a seven-bit length. Longer payloads are
// represented by single-child decisions with an eight-bit prefix length.
// The decision tests the first bit after the prefix.
func longRadixText(text []byte) *radixBranch {
	if len(text) <= 128 {
		return &radixBranch{text: text, size: len(text), terminal: true}
	}
	prefix := min(256, len(text)-128)
	child := longRadixText(text[prefix:])
	node := &radixBranch{text: text[:prefix], size: 9 + prefix + child.size}
	node.children[text[prefix]>>7] = child
	return node
}

type radixBuilder struct {
	pages        []*radixPage
	first, limit int
}

func (b *radixBuilder) newPage(root bool) (*radixPage, error) {
	n := b.first + len(b.pages)
	if n >= b.limit {
		return nil, fmt.Errorf("ibmi radix index: segment capacity exceeded")
	}
	p := &radixPage{number: n, next: 16, data: make([]byte, PageBytes)}
	p.data[3] = 0x55
	if root {
		p.next = 8
		p.data[3] = 0xcc
	}
	b.pages = append(b.pages, p)
	return p, nil
}

// A routing page points to independently packed subtrees. Child pages retain
// the two ancestor addresses and start a new chain for the XOR offsets.
func (b *radixBuilder) node(p *radixPage, at, prev, grand int, right byte, n *radixBranch, route bool) error {
	be := binary.BigEndian
	if n == nil {
		p.data[at] = 0x60
		return nil
	}
	// The child root carries its left/right bit in the decision opcode.
	// A terminal text node has no direction field and stays in its parent.
	if route && at != 0 && !n.terminal && n.size <= PageBytes-16 {
		child, err := b.newPage(false)
		if err != nil {
			return err
		}
		p.data[at] = 0xc0
		be.PutUint16(p.data[at+1:], uint16(child.number<<4))
		be.PutUint16(child.data[8:], uint16(p.number*PageBytes+grand))
		be.PutUint16(child.data[12:], uint16(p.number*PageBytes+prev))
		return b.node(child, 0, 0, 0, right, n, false)
	}
	if n.terminal {
		return p.putText(at, n.text)
	}
	size, op := 6, byte(0x90)
	if len(n.text) > 0 {
		size += 3
		op = 0x80
	}
	pair, err := p.reserve(size)
	if err != nil {
		return err
	}
	p.data[at] = op | right | byte(n.bit)
	be.PutUint16(p.data[at+1:], uint16(prev^pair))
	if len(n.text) > 0 {
		if err := p.putText(pair+6, n.text); err != nil {
			return err
		}
	}
	if err := b.node(p, pair, at, prev, 0, n.children[0], route); err != nil {
		return err
	}
	return b.node(p, pair+3, at, prev, 8, n.children[1], route)
}

func buildRadix(first, capacity int, records []radixRecord, highRoot bool) ([]byte, error) {
	if len(records) == 0 {
		return nil, nil
	}
	for i, r := range records {
		if len(r.key) == 0 || len(r.data) > 64 || !bytes.HasPrefix(r.data, r.key) || i > 0 && bytes.Compare(records[i-1].key, r.key) >= 0 {
			return nil, fmt.Errorf("ibmi radix index: invalid or out-of-order record %d", i)
		}
	}
	tree, err := planRadix(records, 0, 3, highRoot || len(records) == 1)
	if err != nil {
		return nil, err
	}
	return encodeRadix(first, capacity, tree)
}

func encodeRadix(first, capacity int, tree *radixBranch) ([]byte, error) {
	b := radixBuilder{first: first, limit: capacity}
	root, err := b.newPage(true)
	if err != nil {
		return nil, err
	}
	if err = b.node(root, 0, 0, 0, 0, tree, tree.size > PageBytes-8); err != nil {
		return nil, err
	}
	data := make([]byte, len(b.pages)*PageBytes)
	for i, p := range b.pages {
		binary.BigEndian.PutUint16(p.data[4:], uint16(PageBytes-p.next))
		binary.BigEndian.PutUint16(p.data[6:], uint16(p.number*PageBytes+p.next))
		copy(data[i*PageBytes:], p.data[:])
	}
	return data, nil
}

// Build a 0401 MACHINDX base page and its consecutively allocated radix-3
// nodes. Page zero is the storage-management segment header in the load source.
func componentRadix(segment uint64, capacity int, entries []componentFence) ([]byte, error) {
	if capacity < 3 || capacity > 4096 || segment == 0 || segment&0xffffff != 0 {
		return nil, fmt.Errorf("ibmi component index: invalid segment geometry")
	}
	be := binary.BigEndian
	records := make([]radixRecord, len(entries))
	for i, f := range entries {
		if f.key&0xfff != 0 || f.leaf == 0 || f.leaf&0xfff != 0 {
			return nil, fmt.Errorf("ibmi component index: invalid fence at %d", i)
		}
		raw := make([]byte, 18)
		be.PutUint64(raw, f.key)
		be.PutUint64(raw[8:], f.leaf)
		be.PutUint16(raw[16:], f.generation)
		records[i] = radixRecord{key: raw[:8], data: raw}
	}
	nodes, err := buildRadix(2, capacity, records, true)
	if err != nil {
		return nil, err
	}
	out := make([]byte, PageBytes+len(nodes))
	copy(out[PageBytes:], nodes)
	nPages := len(nodes) / PageBytes
	be.PutUint32(out[4:], 0x00ea0401)
	be.PutUint64(out[8:], 0xd4c1c3c8c9d5c4e7)
	be.PutUint64(out[0x20:], 256)
	be.PutUint64(out[0x28:], 1)
	be.PutUint64(out[0x38:], 0x100000000000)
	be.PutUint64(out[0x98:], 1)
	be.PutUint64(out[0xd8:], 0x8000f00)
	be.PutUint64(out[0xe0:], 0xe20001)
	be.PutUint64(out[0x2c0:], segment)
	if len(entries) > 0 {
		out[4] = 0xea
		be.PutUint64(out[0x10:], uint64(len(entries)))
		be.PutUint64(out[0x18:], uint64(len(entries)))
		be.PutUint64(out[0x40:], 0x400000000000)
		be.PutUint64(out[0x48:], 0x809f000000000000)
		be.PutUint64(out[0x80:], segment+2*PageBytes)
		be.PutUint64(out[0x88:], uint64(nPages))
		be.PutUint64(out[0x90:], 1<<63)
		be.PutUint32(out[0xa0:], 0x18)
		be.PutUint64(out[0x100:], 1<<63)
	}
	next := 2 + nPages
	be.PutUint32(out[0xa4:], uint32((capacity-next)*PageBytes))
	be.PutUint64(out[0xa8:], segment+uint64(next*PageBytes))
	return out, nil
}
