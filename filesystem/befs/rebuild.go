package befs

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"slices"

	"github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

const groupShift = 16
const groupBlocks = int64(1 << groupShift)

type builder struct {
	blockSize, blocks int64
	next              int64
	parts             []filesystem.ExtentSpec
}

// Rebuild constructs a clean, sparsely backed BFS volume from the logical file
// streams and inode metadata of a clean source. Inode numbers, allocation
// groups, data runs, allocation bitmap and journal are allocated anew. The
// source is borrowed only for the logical bytes of file and attribute streams.
func Rebuild(ctx context.Context, source storage.Reader, size int64) (starfile.File, error) {
	v, err := openVolume(source)
	if err != nil {
		return nil, err
	}
	nodes, err := v.readInodes(ctx)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		size = v.blocks * v.blockSize
	}
	if size < 1<<20 || size > 1<<40 || size%v.blockSize != 0 {
		return nil, fmt.Errorf("invalid BFS output size %d", size)
	}

	b := builder{blockSize: v.blockSize, blocks: size / v.blockSize}
	groups := storage.CeilDiv(b.blocks, groupBlocks)
	groupBitmapBlocks := groupBlocks / (8 * b.blockSize)
	bitmapBlocks := groups * groupBitmapBlocks
	// Reserve the header, allocation-group bitmaps and a fresh empty log.
	journal := run{block: 1 + bitmapBlocks, count: min(2048, b.blocks/16)}
	if journal.block/groupBlocks != (journal.block+journal.count-1)/groupBlocks {
		journal.block = storage.CeilDiv(journal.block, groupBlocks) * groupBlocks
	}
	b.next = journal.block + journal.count
	if b.next+int64(len(nodes)) >= b.blocks {
		return nil, fmt.Errorf("BFS output has no space for metadata")
	}

	ids := make([]int64, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	// A monotonic remap preserves the vnode order in index duplicate lists.
	remap := make(map[int64]int64, len(ids))
	for _, id := range ids {
		remap[id] = b.next
		b.next++
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.writeInode(nodes[id], remap, remap[id]); err != nil {
			return nil, fmt.Errorf("rebuild BFS inode %d: %w", id, err)
		}
	}

	header := make([]byte, b.blockSize)
	super := header[superOffset:]
	copy(super[:32], v.super[:32])
	le.PutUint32(super[32:], magic1)
	le.PutUint32(super[36:], littleOrder)
	le.PutUint32(super[40:], uint32(b.blockSize))
	le.PutUint32(super[44:], uint32(bits.TrailingZeros64(uint64(b.blockSize))))
	le.PutUint64(super[48:], uint64(b.blocks))
	le.PutUint64(super[56:], uint64(b.next))
	le.PutUint32(super[64:], uint32(b.blockSize))
	le.PutUint32(super[68:], magic2)
	le.PutUint32(super[72:], uint32(groupBitmapBlocks))
	le.PutUint32(super[76:], groupShift)
	le.PutUint32(super[80:], uint32(groups))
	le.PutUint32(super[84:], clean)
	encodeRun(super[88:], journal)
	le.PutUint64(super[96:], uint64(journal.block))
	le.PutUint64(super[104:], uint64(journal.block))
	le.PutUint32(super[112:], magic3)
	encodeRun(super[116:], run{remap[v.root], 1})
	if v.index != 0 {
		encodeRun(super[124:], run{remap[v.index], 1})
	}
	b.addBytes(0, header)
	bitmap := make([]byte, bitmapBlocks*b.blockSize)
	for block := int64(0); block < b.next; block++ {
		bitmap[block/8] |= 1 << (block % 8)
	}
	b.addBytes(1, bitmap)
	return filesystem.NewGeneratedImage("rebuilt BFS volume", size, b.parts), nil
}

func encodeRun(dst []byte, r run) {
	le.PutUint32(dst, uint32(r.block>>groupShift))
	le.PutUint16(dst[4:], uint16(r.block&(groupBlocks-1)))
	le.PutUint16(dst[6:], uint16(r.count))
}

func (b *builder) addBytes(block int64, data []byte) {
	b.parts = append(b.parts, filesystem.ExtentSpec{
		Start: block * b.blockSize, Size: int64(len(data)), Data: data,
	})
}

func (b *builder) writeInode(n *inode, remap map[int64]int64, id int64) error {
	dst := n.header
	encodeRun(dst[4:], run{id, 1})
	for _, ref := range []struct {
		offset int
		id     int64
	}{{inodeParent, n.parent}, {inodeAttrs, n.attrs}} {
		if ref.id == 0 {
			continue
		}
		mapped, ok := remap[ref.id]
		if !ok {
			return fmt.Errorf("unknown inode reference %d", ref.id)
		}
		encodeRun(dst[ref.offset:], run{mapped, 1})
	}
	if n.tree != nil {
		for _, offset := range n.tree.values {
			ref := int64(le.Uint64(n.tree.data[offset:]))
			mapped, ok := remap[ref]
			if !ok {
				return fmt.Errorf("BFS tree refers to unknown inode %d", ref)
			}
			le.PutUint64(n.tree.data[offset:], uint64(mapped))
		}
		n.data = &starfile.Bytes{Data: n.tree.data}
	}
	if n.data != nil {
		if err := b.writeStream(dst[streamStart:streamEnd], n.data); err != nil {
			return err
		}
	}
	b.addBytes(id, dst)
	return nil
}

func (b *builder) writeStream(header []byte, source storage.Reader) error {
	clear(header)
	le.PutUint64(header[136:], uint64(source.Size()))
	if source.Size() == 0 {
		return nil
	}
	left := storage.CeilDiv(source.Size(), b.blockSize)
	if left > b.blocks-b.next {
		return fmt.Errorf("BFS output is full")
	}
	file := starfile.NewReader("BFS stream", source)
	var runs []run
	for off := int64(0); left > 0; {
		n := min(left, math.MaxUint16, groupBlocks-b.next%groupBlocks)
		runs = append(runs, run{b.next, n})
		span := n * b.blockSize
		b.parts = append(b.parts, filesystem.ExtentSpec{
			Start: b.next * b.blockSize, Size: min(span, source.Size()-off), Offset: off, File: file,
		})
		b.next += n
		left -= n
		off += span
	}
	direct := min(len(runs), directRuns)
	var directBytes int64
	for i, r := range runs[:direct] {
		encodeRun(header[i*runBytes:], r)
		directBytes += r.count * b.blockSize
	}
	le.PutUint64(header[96:], uint64(directBytes))
	if direct == len(runs) {
		return nil
	}
	rest := runs[direct:]
	blocks := storage.CeilDiv(int64(len(rest))*runBytes, b.blockSize)
	if blocks > b.blocks-b.next || blocks > groupBlocks-b.next%groupBlocks || blocks > math.MaxUint16 {
		return fmt.Errorf("BFS output has no room for a contiguous indirect table")
	}
	table := make([]byte, blocks*b.blockSize)
	for i, r := range rest {
		encodeRun(table[i*runBytes:], r)
	}
	encodeRun(header[104:], run{b.next, blocks})
	le.PutUint64(header[112:], uint64(storage.CeilDiv(source.Size(), b.blockSize)*b.blockSize))
	b.addBytes(b.next, table)
	b.next += blocks
	return nil
}
