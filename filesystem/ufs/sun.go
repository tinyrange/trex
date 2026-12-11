// Historical Sun FFS uses UFS1 inodes, 16-bit directory name lengths and
// fixed-layout cylinder groups. Solaris x86 stores multibyte fields in
// little-endian order and exchanges the fs_state and fs_npsect fields.
package ufs

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"path"
	"strings"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
)

const (
	sunFPG = 2048
	sunIPG = 896

	sunFrag = 1024
)

type sunFFS struct {
	order                            binary.ByteOrder
	blockSize, inodeStart, dataStart int
	solaris, nextStep                bool
	directoryBlock, summaryFrags     int
	image                            []byte
	used                             []bool
	next                             int
	entries                          []unixfs.Entry
	inodes                           map[string]int
	children                         map[string][]string
	links                            map[int]int
	stamp                            uint32
}

func buildSun(ctx context.Context, entries []unixfs.Entry, opts BuildOptions) (storage.Reader, error) {
	limit := int64(128 << 20)
	if opts.Layout == "nextstep" {
		limit = 1 << 30
	}
	if opts.Extra != 0 || opts.Size <= 0 || opts.Size%(sunFPG*sunFrag) != 0 || opts.Size > limit {
		return nil, fmt.Errorf("sun FFS: specify capacity in whole 2 MiB cylinder groups up to %d MiB", limit>>20)
	}
	b := sunFFS{order: binary.BigEndian, image: make([]byte, opts.Size), used: make([]bool, opts.Size/sunFrag), entries: entries,
		inodes: map[string]int{}, children: map[string][]string{}, links: map[int]int{}, stamp: opts.Timestamp}
	b.blockSize, b.inodeStart, b.directoryBlock = 4096, 28, 512
	if opts.Layout == "nextstep" {
		b.blockSize, b.inodeStart, b.directoryBlock = 8192, 32, 1024
	}
	b.solaris = opts.Layout == "solaris-sparc" || opts.Layout == "solaris-x86"
	b.nextStep = opts.Layout == "nextstep"
	if opts.Layout == "solaris-x86" || opts.Layout == "sun386i" || opts.Layout == "ultrix" {
		b.order = binary.LittleEndian
	}
	if b.solaris || opts.Layout == "sun386i" || opts.Layout == "ultrix" {
		// Sun386i, Solaris and Ultrix use 8 KiB blocks in the release media.
		b.blockSize, b.inodeStart = 8192, 32
	}
	b.dataStart = b.inodeStart + sunIPG*128/sunFrag
	groups := len(b.used) / sunFPG
	for g := 0; g < groups; g++ {
		start := 16
		if g == 0 {
			start = 0
		}
		for i := start; i < b.dataStart; i++ {
			b.used[g*sunFPG+i] = true
		}
	}
	b.summaryFrags = (groups*16 + sunFrag - 1) / sunFrag
	for i := 0; i < b.summaryFrags; i++ {
		b.used[b.dataStart+i] = true
	}
	ino := 2
	for _, e := range entries {
		if e.UID > 65535 || e.GID > 65535 || e.Major > 255 || e.Minor > 255 || len(e.Xattrs) > 0 {
			return nil, fmt.Errorf("sun FFS: unrepresentable metadata for %q", e.Path)
		}
		if !e.Hardlink {
			b.inodes[e.Path] = ino
			ino++
		}
		if e.Path != "." {
			p := path.Dir(e.Path)
			b.children[p] = append(b.children[p], e.Path)
		}
	}
	if ino > groups*sunIPG {
		return nil, fmt.Errorf("sun FFS: out of inodes")
	}
	for _, e := range entries {
		if e.Hardlink {
			b.inodes[e.Path] = b.inodes[e.Target]
		}
		b.links[b.inodes[e.Path]]++
		if e.Mode&0170000 == unixfs.Directory {
			b.links[b.inodes[path.Dir(e.Path)]]++
		}
	}
	// "." at each directory and ".." at root; other ".." links were counted above.
	for _, e := range entries {
		if e.Path != "." && e.Mode&0170000 == unixfs.Directory {
			b.links[b.inodes[e.Path]]++
		}
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !e.Hardlink {
			if err := b.inode(e); err != nil {
				return nil, fmt.Errorf("sun FFS: %s: %w", e.Path, err)
			}
		}
	}
	b.finish(ino)
	return bytes.NewReader(b.image), nil
}

func (b *sunFFS) alloc(size int) (int, []byte, error) {
	n := (size + sunFrag - 1) / sunFrag
	for b.next+n <= len(b.used) {
		start := b.next
		fpb := b.blockSize / sunFrag
		if start%fpb+n > fpb {
			b.next = (start + fpb - 1) &^ (fpb - 1)
			continue
		}
		b.next++
		free := true
		for j := 0; j < n; j++ {
			if b.used[start+j] {
				free = false
				break
			}
		}
		if !free {
			continue
		}
		for j := 0; j < n; j++ {
			b.used[start+j] = true
		}
		b.next = start + n
		return start, b.image[start*sunFrag : start*sunFrag+size], nil
	}
	return 0, nil, fmt.Errorf("out of data blocks")
}

func (b *sunFFS) directory(e unixfs.Entry) ([]byte, error) {
	var data []byte
	last := 0
	add := func(name string, ino int) error {
		if len(name) > 255 {
			return fmt.Errorf("name too long")
		}
		size := (8 + len(name) + 1 + 3) &^ 3
		if rem := b.directoryBlock - len(data)%b.directoryBlock; rem < size {
			b.order.PutUint16(data[last+4:], uint16(len(data)-last+rem))
			data = append(data, make([]byte, rem)...)
		}
		last = len(data)
		data = append(data, make([]byte, size)...)
		b.order.PutUint32(data[last:], uint32(ino))
		b.order.PutUint16(data[last+4:], uint16(size))
		b.order.PutUint16(data[last+6:], uint16(len(name)))
		copy(data[last+8:], name)
		return nil
	}
	add(".", b.inodes[e.Path])
	add("..", b.inodes[path.Dir(e.Path)])
	for _, child := range b.children[e.Path] {
		if err := add(path.Base(child), b.inodes[child]); err != nil {
			return nil, err
		}
	}
	padding := (-len(data)) & (b.directoryBlock - 1)
	b.order.PutUint16(data[last+4:], uint16(len(data)-last+padding))
	return append(data, make([]byte, padding)...), nil
}

func (b *sunFFS) inode(e unixfs.Entry) error {
	ino := b.inodes[e.Path]
	pos := (ino/sunIPG*sunFPG+b.inodeStart)*sunFrag + (ino%sunIPG)*128
	raw := b.image[pos : pos+128]
	if b.links[ino] > 32767 {
		return fmt.Errorf("too many links")
	}
	for i, v := range []uint32{e.Mode, uint32(b.links[ino]), e.UID, e.GID} {
		b.order.PutUint16(raw[i*2:], uint16(v))
	}
	if b.solaris {
		b.order.PutUint32(raw[116:], e.UID)
		b.order.PutUint32(raw[120:], e.GID)
	}
	for _, i := range []int{16, 24, 32} {
		b.order.PutUint32(raw[i:], e.Mtime)
	}
	var source io.ReaderAt
	var size int64
	switch e.Mode & 0170000 {
	case unixfs.Regular:
		source, size = e.Data, e.Data.Size()
	case unixfs.Directory:
		d, err := b.directory(e)
		if err != nil {
			return err
		}
		source, size = bytes.NewReader(d), int64(len(d))
	case unixfs.Symlink:
		source, size = strings.NewReader(e.Target), int64(len(e.Target))
	case unixfs.Character, unixfs.Block:
		devOffset := 40
		if b.solaris && b.order == binary.LittleEndian {
			devOffset = 44
		}
		b.order.PutUint32(raw[devOffset:], e.Major<<8|e.Minor)
	}
	b.order.PutUint64(raw[8:], uint64(size))
	if size > int64(len(b.image)) {
		return fmt.Errorf("file exceeds capacity")
	}
	remaining := size
	dataOffset := int64(0)
	var sectors uint32
	// Each indirect block holds one fragment address per word.
	var writeTree func(int) (int, error)
	writeTree = func(level int) (int, error) {
		n := b.blockSize
		if level == 0 && dataOffset < 12*int64(b.blockSize) {
			n = int(min(remaining, int64(n)))
		}
		frag, d, err := b.alloc(n)
		if err != nil {
			return 0, err
		}
		sectors += uint32((n + sunFrag - 1) / sunFrag * 2)
		if level == 0 {
			length := min(n, int(remaining))
			got, err := source.ReadAt(d[:length], dataOffset)
			if got != length {
				return 0, io.ErrUnexpectedEOF
			}
			if err != nil && err != io.EOF {
				return 0, err
			}
			remaining -= int64(length)
			dataOffset += int64(length)
		} else {
			for off := 0; remaining > 0 && off < len(d); off += 4 {
				child, err := writeTree(level - 1)
				if err != nil {
					return 0, err
				}
				b.order.PutUint32(d[off:], uint32(child))
			}
		}
		return frag, nil
	}
	for slot := 0; remaining > 0; slot++ {
		if slot >= 15 {
			return fmt.Errorf("file exceeds UFS addressing")
		}
		frag, err := writeTree(max(0, slot-11))
		if err != nil {
			return err
		}
		b.order.PutUint32(raw[40+slot*4:], uint32(frag))
	}
	b.order.PutUint32(raw[104:], sectors)
	return nil
}

func (b *sunFFS) finish(nextInode int) {
	groups := len(b.used) / sunFPG
	dirs := make([]int, groups)
	for _, e := range b.entries {
		if e.Mode&0170000 == unixfs.Directory {
			dirs[b.inodes[e.Path]/sunIPG]++
		}
	}
	sb := b.image[8192 : 8192+2048]
	put := func(pos int, v int) { b.order.PutUint32(sb[pos:], uint32(v)) }
	// Cylinder groups are unstaggered, 16 cylinders of 8 tracks x 32 sectors.
	for key, v := range map[int]int{8: 16, 12: 24, 16: b.inodeStart, 20: b.dataStart, 28: -1, 32: int(b.stamp), 36: len(b.used), 40: len(b.used) - (b.dataStart-16)*groups - 16 - b.summaryFrags, 44: groups, 48: b.blockSize, 52: sunFrag, 56: b.blockSize / sunFrag, 60: 5, 64: 4, 68: 60, 72: -b.blockSize, 76: -sunFrag, 80: bits.TrailingZeros(uint(b.blockSize)), 84: 10, 88: 1, 92: 256, 96: bits.TrailingZeros(uint(b.blockSize / sunFrag)), 100: 1, 104: 2048, 108: -b.blockSize / 16, 112: bits.TrailingZeros(uint(b.blockSize / 16)), 116: b.blockSize / 4, 120: b.blockSize / 128, 124: 2, 152: b.dataStart, 156: b.summaryFrags * sunFrag, 160: 2048, 164: 8, 168: 32, 172: 256, 176: 16 * groups, 180: 16, 184: sunIPG, 188: sunFPG, 132: 32, 136: 1, 1356: -1, 1360: 8, 1372: 0x11954} {
		put(key, v)
	}
	b.order.PutUint64(sb[1340:], uint64(b.blockSize-1))
	b.order.PutUint64(sb[1348:], sunFrag-1)
	if b.solaris {
		sb[209] = 1 // FSCLEAN
		state := 1336
		if b.order == binary.LittleEndian {
			state = 132
			put(1336, 32)
		}
		put(state, int(uint32(0x7c269d38)-b.stamp))
	}
	if b.nextStep {
		// NeXT UFS uses these words for the legacy spare fields. The
		// kernel clears the fragment high-water mark on mounting.
		put(132, 0)
		put(136, 0)
		sb[209] = 1 // FS_STATE_CLEAN
	}
	fpb := b.blockSize / sunFrag
	var totals [4]int
	for g := 0; g < groups; g++ {
		cg := b.image[(g*sunFPG+24)*sunFrag:][:2048]
		b.order.PutUint32(cg[8:], b.stamp)
		b.order.PutUint32(cg[12:], uint32(g))
		// fsck records the final group as ncyl % cpg, including zero
		// for our integral cylinder-group geometry.
		if g+1 < groups {
			b.order.PutUint16(cg[16:], 16)
		}
		b.order.PutUint16(cg[18:], sunIPG)
		b.order.PutUint32(cg[20:], sunFPG)
		b.order.PutUint32(cg[980:], 0x090255)
		allocated := max(0, min(sunIPG, nextInode-g*sunIPG))
		for i := 0; i < allocated; i++ {
			cg[724+i/8] |= 1 << uint(i%8)
		}
		count := [4]int{dirs[g], 0, sunIPG - allocated, 0}
		for block := 0; block < sunFPG; block += fpb {
			free, run := 0, 0
			for j := 0; j <= fpb; j++ {
				if j < fpb && !b.used[g*sunFPG+block+j] {
					bit := block + j
					cg[984+bit/8] |= 1 << uint(bit%8)
					free++
					run++
					continue
				}
				if run > 0 && run < fpb {
					p := 52 + 4*run
					b.order.PutUint32(cg[p:], b.order.Uint32(cg[p:])+1)
				}
				run = 0
			}
			if free == fpb {
				count[1]++
				cyl := block * 2 / 256
				rot := block * 2 % 32 * 8 / 32
				p := 84 + cyl*4
				b.order.PutUint32(cg[p:], b.order.Uint32(cg[p:])+1)
				p = 212 + (cyl*8+rot)*2
				b.order.PutUint16(cg[p:], b.order.Uint16(cg[p:])+1)
			} else {
				count[3] += free
			}
		}
		for i, n := range count {
			b.order.PutUint32(cg[24+i*4:], uint32(n))
			b.order.PutUint32(b.image[b.dataStart*sunFrag+g*16+i*4:], uint32(n))
			totals[i] += n
		}
	}
	for i, n := range totals {
		put(192+i*4, n)
	}
	for g := 0; g < groups; g++ {
		copy(b.image[(g*sunFPG+16)*sunFrag:], sb)
	}
}
