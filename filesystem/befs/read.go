// Package befs reads and rebuilds little-endian Be File System volumes.
package befs

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	superOffset = 512
	superSize   = 512
	magic1      = 0x42465331
	magic2      = 0xdd121031
	magic3      = 0x15b6830e
	littleOrder = 0x42494745
	clean       = 0x434c454e

	inodeMagic = 0x3bbe0ad9
	modeType   = 0o170000
	directory  = 0o040000
	symlink    = 0o120000
	longLink   = 0x40

	inodeParent = 44
	inodeAttrs  = 52
	streamStart = 72
	streamEnd   = 216
	directRuns  = 12
	runBytes    = 8
)

var le = binary.LittleEndian

type volume struct {
	source      storage.Reader
	super       []byte
	blockSize   int64
	blocks      int64
	groupShift  uint
	root, index int64
}

type run struct {
	block int64
	count int64
}

func readAt(r storage.Reader, data []byte, offset int64) error {
	_, err := io.ReadFull(io.NewSectionReader(r, offset, int64(len(data))), data)
	return err
}

func openVolume(source storage.Reader) (*volume, error) {
	header := make([]byte, superSize)
	if err := readAt(source, header, superOffset); err != nil {
		return nil, fmt.Errorf("BFS superblock: %w", err)
	}
	if le.Uint32(header[32:]) != magic1 || le.Uint32(header[68:]) != magic2 ||
		le.Uint32(header[112:]) != magic3 || le.Uint32(header[36:]) != littleOrder {
		return nil, fmt.Errorf("expected a little-endian BFS superblock")
	}
	if le.Uint32(header[84:]) != clean {
		return nil, fmt.Errorf("BFS journal is dirty")
	}
	size := int64(le.Uint32(header[40:]))
	shift := le.Uint32(header[44:])
	blockCount := int64(le.Uint64(header[48:]))
	groupShift := uint(le.Uint32(header[76:]))
	if size < 1024 || size > 8192 || shift > 13 || size != 1<<shift ||
		le.Uint32(header[64:]) != uint32(size) || groupShift < uint(shift)+3 || groupShift > 16 ||
		blockCount < 10 || blockCount > source.Size()/size ||
		int64(le.Uint32(header[80:])) != storage.CeilDiv(blockCount, 1<<groupShift) {
		return nil, fmt.Errorf("invalid BFS block geometry")
	}
	v := &volume{source: source, super: header, blockSize: size, blocks: blockCount, groupShift: groupShift}
	var err error
	if v.root, err = v.inodeRef(header[116:]); err != nil || v.root == 0 {
		return nil, fmt.Errorf("invalid BFS root inode")
	}
	if v.index, err = v.inodeRef(header[124:]); err != nil {
		return nil, fmt.Errorf("invalid BFS indices inode: %w", err)
	}
	return v, nil
}

func (v *volume) decodeRun(data []byte) (run, error) {
	if le.Uint64(data) == 0 {
		return run{}, nil
	}
	group := int64(le.Uint32(data))
	start, count := int64(le.Uint16(data[4:])), int64(le.Uint16(data[6:]))
	block := group<<v.groupShift | start
	if count == 0 || start+count > 1<<v.groupShift || block >= v.blocks || count > v.blocks-block {
		return run{}, fmt.Errorf("BFS block run %d:%d+%d outside volume", group, start, count)
	}
	return run{block, count}, nil
}

func (v *volume) inodeRef(data []byte) (int64, error) {
	r, err := v.decodeRun(data)
	if err != nil {
		return 0, err
	}
	if r.count > 1 || r.count == 1 && r.block == 0 {
		return 0, fmt.Errorf("invalid BFS inode run")
	}
	return r.block, nil
}

type inode struct {
	header        []byte
	parent, attrs int64
	data          storage.Reader
	tree          *btree
}

func (v *volume) readInode(id int64) (*inode, error) {
	if id <= 0 || id >= v.blocks {
		return nil, fmt.Errorf("BFS inode %d outside volume", id)
	}
	header := make([]byte, v.blockSize)
	if err := readAt(v.source, header, id*v.blockSize); err != nil {
		return nil, err
	}
	self, err := v.inodeRef(header[4:])
	if err != nil || self != id || le.Uint32(header) != inodeMagic ||
		le.Uint32(header[64:]) != uint32(v.blockSize) || le.Uint32(header[24:])&0x31 != 1 {
		return nil, fmt.Errorf("invalid BFS inode %d", id)
	}
	parent, err := v.inodeRef(header[inodeParent:])
	if err != nil {
		return nil, err
	}
	attrs, err := v.inodeRef(header[inodeAttrs:])
	if err != nil {
		return nil, err
	}
	n := &inode{header: header, parent: parent, attrs: attrs}
	if le.Uint32(header[20:])&modeType == symlink && le.Uint32(header[24:])&longLink == 0 {
		return n, nil
	}
	n.data, err = v.readStream(header[streamStart:streamEnd])
	return n, err
}

func (v *volume) readStream(header []byte) (storage.Reader, error) {
	left := int64(le.Uint64(header[136:]))
	if left < 0 || left > v.blocks*v.blockSize {
		return nil, fmt.Errorf("invalid BFS stream size %d", left)
	}
	var ranges []storage.Range
	addRun := func(r run) error {
		length := min(left, r.count*v.blockSize)
		ranges = append(ranges, storage.Range{Source: v.source, Offset: r.block * v.blockSize, Length: length})
		left -= length
		return nil
	}
	consume := func(data []byte, add func(run) error) error {
		for offset := 0; offset < len(data) && left > 0; offset += runBytes {
			r, err := v.decodeRun(data[offset:])
			if err != nil {
				return err
			}
			if r.count == 0 {
				return nil
			}
			if err := add(r); err != nil {
				return err
			}
		}
		return nil
	}
	readTable := func(table run, add func(run) error) error {
		buf := make([]byte, v.blockSize)
		for i := int64(0); i < table.count && left > 0; i++ {
			if err := readAt(v.source, buf, (table.block+i)*v.blockSize); err != nil {
				return err
			}
			if err := consume(buf, add); err != nil {
				return err
			}
		}
		return nil
	}
	if err := consume(header[:directRuns*runBytes], addRun); err != nil {
		return nil, err
	}
	for _, table := range []struct {
		offset int
		add    func(run) error
	}{{104, addRun}, {120, func(r run) error { return readTable(r, addRun) }}} {
		if left == 0 {
			break
		}
		r, err := v.decodeRun(header[table.offset:])
		if err != nil {
			return nil, err
		}
		if err := readTable(r, table.add); err != nil {
			return nil, err
		}
	}
	if left != 0 {
		return nil, fmt.Errorf("BFS stream is missing %d bytes", left)
	}
	return storage.Compose(ranges...)
}

// readInodes follows the namespace and each inode's external attribute tree.
// Secondary indices refer to existing inodes and do not own them.
func (v *volume) readInodes(ctx context.Context) (map[int64]*inode, error) {
	pending := []int64{v.root}
	if v.index != 0 {
		pending = append(pending, v.index)
	}
	nodes := map[int64]*inode{}
	for len(pending) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if nodes[id] != nil {
			continue
		}
		n, err := v.readInode(id)
		if err != nil {
			return nil, fmt.Errorf("BFS inode %d: %w", id, err)
		}
		nodes[id] = n
		if n.attrs != 0 {
			pending = append(pending, n.attrs)
		}
		if le.Uint32(n.header[20:])&modeType != directory {
			continue
		}
		indexContents := v.index != 0 && n.parent == v.index && id != v.index
		n.tree, err = readTree(n.data, indexContents)
		if err != nil {
			return nil, fmt.Errorf("BFS directory or index inode %d: %w", id, err)
		}
		if !indexContents {
			for _, offset := range n.tree.values {
				pending = append(pending, int64(le.Uint64(n.tree.data[offset:])))
			}
		}
	}
	return nodes, nil
}
