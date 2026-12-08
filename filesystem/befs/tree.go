package befs

import (
	"fmt"
	"math"

	"github.com/tinyrange/trex/storage"
)

const treeMagic = 0x69f6c2e8
const noLink = uint64(math.MaxUint64)

type btree struct {
	data     []byte
	nodeSize int
	values   []int
}

// readTree retains the tree topology and keys. It locates every vnode number
// in the live leaves, including the duplicate lists of secondary indices.
func readTree(source storage.Reader, index bool) (*btree, error) {
	size := source.Size()
	if size < 40 || size > 64<<20 {
		return nil, fmt.Errorf("invalid BFS tree size %d", size)
	}
	data := make([]byte, size)
	if err := readAt(source, data, 0); err != nil {
		return nil, err
	}
	nodeSize := int(le.Uint32(data[4:]))
	maxSize := le.Uint64(data[32:])
	if le.Uint32(data) != treeMagic || nodeSize < 128 || nodeSize > 8192 ||
		nodeSize&(nodeSize-1) != 0 || maxSize > uint64(len(data)) || maxSize%uint64(nodeSize) != 0 {
		return nil, fmt.Errorf("invalid BFS tree header")
	}
	t := &btree{data: data[:maxSize], nodeSize: nodeSize}
	pending := []uint64{le.Uint64(data[16:])}
	visited := map[uint64]bool{}
	duplicates := map[uint64]bool{}
	for len(pending) != 0 {
		off := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if visited[off] {
			return nil, fmt.Errorf("repeated BFS tree node %#x", off)
		}
		visited[off] = true
		node, err := t.node(off)
		if err != nil {
			return nil, err
		}
		overflow := le.Uint64(node[16:])
		count := int(le.Uint16(node[24:]))
		keySize := int(le.Uint16(node[26:]))
		keyEnds := (28 + keySize + 7) &^ 7
		values := keyEnds + count*2
		if values+count*8 > nodeSize {
			return nil, fmt.Errorf("invalid BFS tree keys at %#x", off)
		}
		if overflow != noLink {
			pending = append(pending, overflow)
		}
		previous := 0
		for i := 0; i < count; i++ {
			end := int(le.Uint16(node[keyEnds+i*2:]))
			if end <= previous || end > keySize || end-previous > 256 {
				return nil, fmt.Errorf("invalid BFS tree key boundary at %#x", off)
			}
			previous = end
			valueOffset := values + i*8
			value := le.Uint64(node[valueOffset:])
			if overflow != noLink {
				pending = append(pending, value)
			} else if value>>62 >= 2 && index {
				if err := t.duplicateValues(value, duplicates); err != nil {
					return nil, err
				}
			} else {
				t.values = append(t.values, int(off)+valueOffset)
			}
		}
		if previous != keySize {
			return nil, fmt.Errorf("unused bytes in BFS tree key area at %#x", off)
		}
	}
	return t, nil
}

func (t *btree) node(offset uint64) ([]byte, error) {
	size := uint64(t.nodeSize)
	if offset < size || offset%size != 0 || offset >= uint64(len(t.data)) {
		return nil, fmt.Errorf("BFS tree node %#x outside tree", offset)
	}
	return t.data[offset : offset+size], nil
}

func (t *btree) duplicateValues(link uint64, visited map[uint64]bool) error {
	const offsetMask = 0x3ffffffffffffc00
	if t.nodeSize != 1024 {
		return fmt.Errorf("BFS duplicate records require 1024-byte tree nodes")
	}
	offset := link & offsetMask
	if link>>62 == 3 {
		index := int(link & 0x3ff)
		if index >= 16 {
			return fmt.Errorf("invalid BFS duplicate fragment")
		}
		node, err := t.node(offset)
		if err != nil {
			return err
		}
		if visited[link] {
			return fmt.Errorf("repeated BFS duplicate fragment")
		}
		visited[link] = true
		return t.duplicateArray(node[index*64:], int(offset)+index*64, 7)
	}
	for offset != noLink {
		if visited[offset] {
			return fmt.Errorf("cyclic BFS duplicate list")
		}
		visited[offset] = true
		node, err := t.node(offset)
		if err != nil {
			return err
		}
		if err := t.duplicateArray(node[16:], int(offset)+16, 125); err != nil {
			return err
		}
		offset = le.Uint64(node[8:])
	}
	return nil
}

func (t *btree) duplicateArray(data []byte, offset, capacity int) error {
	count := le.Uint64(data)
	if count == 0 || count > uint64(capacity) {
		return fmt.Errorf("invalid BFS duplicate count %d", count)
	}
	for i := 1; i <= int(count); i++ {
		t.values = append(t.values, offset+i*8)
	}
	return nil
}
