// Package fossil builds standalone Plan 9 Fossil volumes. It implements the
// local-disk layout described in /sys/doc/fossil.ms, including local Venti scores.
package fossil

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

const (
	blockSize    = 8192
	headerOffset = 128 << 10
	configOffset = 127 << 10

	labelSize       = 14
	entrySize       = 40
	scoreSize       = 20
	entriesPerBlock = blockSize / entrySize
	pointerSize     = entriesPerBlock * entrySize
	scoresPerBlock  = pointerSize / scoreSize

	blockDirectory = 1 << 3
	entryActive    = 1
	entryDirectory = 1 << 1
	entryLocal     = 1 << 5

	// Directory, append-only and exclusive are the corresponding Plan 9
	// Dir mode bits. On disk Fossil stores them in its own packed mode.
	Directory = 1 << 31
	Append    = 1 << 30
	Exclusive = 1 << 29
)

var be = binary.BigEndian
var zeroScore = sha1.Sum(nil)

type Entry struct {
	Path, Owner, Group string
	Mode, Modified     uint32
	Data               storage.Reader
}

type inode struct {
	Entry
	qid      uint64
	children []*inode
}

type source struct {
	size        uint64
	block, tag  uint32
	kind, depth byte
}

func (s source) put(dst []byte) {
	be.PutUint16(dst[4:], pointerSize)
	be.PutUint16(dst[6:], blockSize)
	dst[8] = entryActive | s.depth<<2
	if s.kind == blockDirectory {
		dst[8] |= entryDirectory
	}
	be.PutUint16(dst[14:], uint16(s.size>>32))
	be.PutUint32(dst[16:], uint32(s.size))
	if s.size == 0 {
		copy(dst[20:], zeroScore[:])
		return
	}
	dst[8] |= entryLocal
	be.PutUint32(dst[32:], s.tag)
	be.PutUint32(dst[36:], s.block)
}

type imageBuilder struct {
	ctx           context.Context
	labelOffset   int64
	dataOffset    int64
	available     uint32
	next, nextTag uint32
	labels        []byte
	extents       []filesystem.ExtentSpec
}

// Build constructs a writable Fossil filesystem's immutable base image. The
// caller can present it through a block overlay. Entries are absolute paths,
// including an explicit directory at /. File payloads are borrowed.
func Build(ctx context.Context, entries []Entry, size int64, config string) (storage.Reader, error) {
	if size < 10*headerOffset || size%blockSize != 0 || size > 32<<30 {
		return nil, fmt.Errorf("fossil: capacity must be a multiple of %d between %d bytes and 32 GiB", blockSize, 10*headerOffset)
	}
	if len(config) > headerOffset-configOffset-len("fossil config\n")-1 || strings.ContainsRune(config, 0) {
		return nil, fmt.Errorf("fossil: invalid filesystem configuration")
	}
	root, nextQID, err := buildTree(entries)
	if err != nil {
		return nil, err
	}
	const labelsPerBlock = blockSize / labelSize
	const super = headerOffset/blockSize + 2
	const label = super + 1
	available := labelsPerBlock * (size/blockSize - label) / (labelsPerBlock + 1)
	labelBlocks := (available + labelsPerBlock - 1) / labelsPerBlock
	data := label + labelBlocks
	b := imageBuilder{
		ctx: ctx, labelOffset: label * blockSize, dataOffset: data * blockSize,
		available: uint32(available), nextTag: 32, labels: make([]byte, labelBlocks*blockSize),
	}
	rootDirectory, rootMetadata, err := b.directory(root)
	if err != nil {
		return nil, err
	}

	// The superblock points to a one-entry anchor. That anchor points to
	// three sources: the root's directory, its metadata, and its own stat.
	stat := metadataBlock([][]byte{directoryEntry(root, "root", 0, 1)})
	statSource, err := b.metadata([][]byte{stat})
	if err != nil {
		return nil, err
	}
	rootEntries := make([]byte, 3*entrySize)
	rootDirectory.put(rootEntries)
	rootMetadata.put(rootEntries[entrySize:])
	statSource.put(rootEntries[2*entrySize:])
	rootSource, err := b.inline(blockDirectory, rootEntries)
	if err != nil {
		return nil, err
	}
	anchor := make([]byte, entrySize)
	rootSource.put(anchor)
	rootBlock, err := b.reserve(blockDirectory, 1, 1)
	if err != nil {
		return nil, err
	}
	b.addData(b.address(rootBlock), anchor)

	header := make([]byte, 24)
	be.PutUint32(header, 0x3776ae89)
	be.PutUint16(header[4:], 1)
	be.PutUint16(header[6:], blockSize)
	be.PutUint32(header[8:], super)
	be.PutUint32(header[12:], label)
	be.PutUint32(header[16:], uint32(data))
	be.PutUint32(header[20:], uint32(data+available))
	superblock := make([]byte, 182)
	be.PutUint32(superblock, 0x2340a3b1)
	be.PutUint16(superblock[4:], 1)
	be.PutUint32(superblock[6:], 1)
	be.PutUint32(superblock[10:], 1)
	be.PutUint64(superblock[14:], nextQID)
	be.PutUint32(superblock[22:], rootBlock)
	be.PutUint32(superblock[26:], math.MaxUint32)
	be.PutUint32(superblock[30:], math.MaxUint32)
	copy(superblock[34:], zeroScore[:])
	copy(superblock[54:], "fossil")
	if config != "" {
		b.addData(configOffset, []byte("fossil config\n"+config))
	}
	b.addData(headerOffset, header)
	b.addData(super*blockSize, superblock)
	b.addData(b.labelOffset, b.labels)
	return filesystem.NewGeneratedImage("Fossil filesystem", size, b.extents), nil
}

func buildTree(entries []Entry) (*inode, uint64, error) {
	nodes := make(map[string]*inode, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Path, "/") || path.Clean(entry.Path) != entry.Path ||
			strings.ContainsRune(entry.Path, 0) || !utf8.ValidString(entry.Path) ||
			len(path.Base(entry.Path)) > 255 || len(entry.Path) > 4096 {
			return nil, 0, fmt.Errorf("fossil: invalid path %q", entry.Path)
		}
		if !validName(entry.Owner) || !validName(entry.Group) || entry.Mode & ^uint32(Directory|Append|Exclusive|0777) != 0 {
			return nil, 0, fmt.Errorf("fossil: invalid metadata for %q", entry.Path)
		}
		if entry.Mode&Directory != 0 && entry.Data != nil || entry.Data != nil && entry.Data.Size() < 0 {
			return nil, 0, fmt.Errorf("fossil: invalid file contents for %q", entry.Path)
		}
		if nodes[entry.Path] != nil {
			return nil, 0, fmt.Errorf("fossil: duplicate path %q", entry.Path)
		}
		nodes[entry.Path] = &inode{Entry: entry}
	}
	root := nodes["/"]
	if root == nil || root.Mode&Directory == 0 {
		return nil, 0, fmt.Errorf("fossil: root directory required")
	}
	qid := uint64(1)
	for _, name := range sortedPaths(nodes) {
		n := nodes[name]
		n.qid = qid
		qid++
		if name != "/" {
			parent := nodes[path.Dir(name)]
			if parent == nil || parent.Mode&Directory == 0 {
				return nil, 0, fmt.Errorf("fossil: missing directory for %q", name)
			}
			parent.children = append(parent.children, n)
		}
	}
	return root, qid, nil
}

func sortedPaths(nodes map[string]*inode) []string {
	paths := make([]string, 0, len(nodes))
	for name := range nodes {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	return paths
}

func validName(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) && !strings.ContainsRune(name, 0)
}

func (b *imageBuilder) address(block uint32) int64 {
	return b.dataOffset + int64(block)*blockSize
}

func (b *imageBuilder) addData(address int64, data []byte) {
	b.extents = append(b.extents, filesystem.ExtentSpec{Start: address, Size: int64(len(data)), Data: data})
}

func (b *imageBuilder) reserve(kind byte, tag, count uint32) (uint32, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if count > b.available-b.next {
		return 0, fmt.Errorf("fossil: filesystem capacity exhausted")
	}
	start := b.next
	b.next += count
	const perBlock = blockSize / labelSize
	for n := start; n < b.next; n++ {
		at := n/perBlock*blockSize + n%perBlock*labelSize
		label := b.labels[at : at+labelSize]
		label[0], label[1] = 1, kind
		be.PutUint32(label[2:], 1)
		be.PutUint32(label[6:], math.MaxUint32)
		be.PutUint32(label[10:], tag)
	}
	return start, nil
}

func (b *imageBuilder) newSource(kind byte, size uint64) source {
	s := source{kind: kind, size: size, tag: b.nextTag}
	b.nextTag++
	return s
}

func (b *imageBuilder) blocks(s source, count uint32) (source, uint32, error) {
	first, err := b.reserve(s.kind, s.tag, count)
	if err != nil {
		return source{}, 0, err
	}
	blocks := make([]uint32, count)
	for i := range blocks {
		blocks[i] = first + uint32(i)
	}
	for len(blocks) > 1 {
		s.depth++
		parents := make([]uint32, 0, (len(blocks)+scoresPerBlock-1)/scoresPerBlock)
		for start := 0; start < len(blocks); start += scoresPerBlock {
			children := blocks[start:min(start+scoresPerBlock, len(blocks))]
			pointers := make([]byte, pointerSize)
			for i := range scoresPerBlock {
				score := pointers[i*scoreSize : (i+1)*scoreSize]
				if i < len(children) {
					be.PutUint32(score[16:], children[i])
				} else {
					copy(score, zeroScore[:])
				}
			}
			index, err := b.reserve(s.kind+s.depth, s.tag, 1)
			if err != nil {
				return source{}, 0, err
			}
			b.addData(b.address(index), pointers)
			parents = append(parents, index)
		}
		blocks = parents
	}
	if len(blocks) != 0 {
		s.block = blocks[0]
	}
	return s, first, nil
}

func (b *imageBuilder) regular(n *inode) (source, error) {
	if n.Data == nil || n.Data.Size() == 0 {
		return b.newSource(0, 0), nil
	}
	size := n.Data.Size()
	if size > int64(b.available)*blockSize {
		return source{}, fmt.Errorf("fossil: %q exceeds filesystem capacity", n.Path)
	}
	s, first, err := b.blocks(b.newSource(0, uint64(size)), uint32((size+blockSize-1)/blockSize))
	if err != nil {
		return source{}, err
	}
	b.extents = append(b.extents, filesystem.ExtentSpec{Start: b.address(first), Size: size, File: starfile.NewReader(n.Path, n.Data)})
	return s, nil
}

func (b *imageBuilder) inline(kind byte, data []byte) (source, error) {
	s, first, err := b.blocks(b.newSource(kind, uint64(len(data))), uint32((len(data)+blockSize-1)/blockSize))
	if err != nil {
		return source{}, err
	}
	if len(data) != 0 {
		b.addData(b.address(first), data)
	}
	return s, nil
}
