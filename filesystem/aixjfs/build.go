package aixjfs

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/tinyrange/trex/storage"
)

// Node describes a file in the virtual filesystem. Hardlink names another
// non-directory node in this volume. Symlink contents are the target bytes.
type Node struct {
	Path, Hardlink               string
	Mode, UID, GID, Device, Time uint32
	Data                         storage.Reader
}
type file struct {
	Node
	number, links int
	children      []*file
}
type builder struct {
	buf                []byte
	blocks, inodes     []bool
	next, nextIndirect int
	stamp              uint32
}

func (b *builder) pg(i int) []byte { return b.buf[i*page : (i+1)*page] }
func (b *builder) ino(i int) []byte {
	group := i / 1024
	start := group * 1024
	if group == 0 {
		start = 32
	}
	pos := start*page + (i%1024)*128
	return b.buf[pos : pos+128]
}
func (b *builder) allocate() (int, error) {
	for b.next < len(b.blocks) && b.blocks[b.next] {
		b.next++
	}
	if b.next == len(b.blocks) {
		return 0, fmt.Errorf("JFS: volume full")
	}
	p := b.next
	b.blocks[p] = true
	b.next++
	return p, nil
}
func inode(d []byte, mode, uid, gid, stamp uint32, links, size, blocks int) {
	be.PutUint32(d, stamp)
	be.PutUint32(d[4:], mode)
	be.PutUint16(d[8:], uint16(links))
	be.PutUint32(d[12:], uid)
	be.PutUint32(d[16:], gid)
	be.PutUint32(d[20:], uint32(size))
	be.PutUint32(d[24:], uint32(blocks))
	for _, off := range []int{28, 36, 44} {
		be.PutUint32(d[off:], stamp)
	}
}
func directory(f *file, parent int) []byte {
	var out []byte
	prev := -1
	add := func(name string, num int) {
		n := (8 + len(name) + 1 + 3) &^ 3
		if len(out)%512+n > 512 {
			pad := 512 - len(out)%512
			be.PutUint16(out[prev+4:], uint16(len(out)-prev+pad))
			out = append(out, make([]byte, pad)...)
		}
		prev = len(out)
		out = append(out, make([]byte, n)...)
		p := out[prev:]
		be.PutUint32(p, uint32(num))
		be.PutUint16(p[4:], uint16(n))
		be.PutUint16(p[6:], uint16(len(name)))
		copy(p[8:], name)
	}
	add(".", f.number)
	add("..", parent)
	for _, x := range f.children {
		add(path.Base(x.Path), x.number)
	}
	pad := (-len(out)) & 511
	be.PutUint16(out[prev+4:], uint16(len(out)-prev+pad))
	return append(out, make([]byte, pad)...)
}

// Build creates a clean, uncompressed filesystem using 4 KiB fragments and
// one inode per page. The volume control block belongs to the LVM layer.
func Build(size int, label string, logDevice, stamp uint32, nodes []Node) ([]byte, error) {
	if size < 4<<20 || size > 256<<20 || size%(4<<20) != 0 {
		return nil, fmt.Errorf("JFS: invalid volume size")
	}
	b := builder{buf: make([]byte, size), blocks: make([]bool, size/page), inodes: make([]bool, size/page), stamp: stamp, nextIndirect: 65}
	for i := 0; i < 16; i++ {
		b.inodes[i] = true
	}
	for group := 0; group < size/(4<<20); group++ {
		start := group * 1024
		if group == 0 {
			start = 32
		}
		for i := start; i < start+32; i++ {
			b.blocks[i] = true
		}
	}
	b.blocks[0], b.blocks[1], b.blocks[31] = true, true, true
	super := b.pg(1)
	be.PutUint32(super, 0x65872143)
	be.PutUint32(super[8:], 1024)
	be.PutUint32(super[16:], uint32(size/512))
	be.PutUint16(super[20:], page)
	copy(super[24:30], label)
	copy(super[30:36], label)
	be.PutUint32(super[36:], logDevice)
	be.PutUint32(super[44:], stamp)
	be.PutUint32(super[48:], 1)
	be.PutUint32(super[52:], page)
	be.PutUint32(super[56:], 1024)
	copy(b.pg(31), super)
	for i := 0; i < 8; i++ {
		mode := uint32(0100644 | 0x10000)
		if i == 0 {
			mode = 0
		}
		inode(b.ino(i), mode, 0, 0, stamp, 1, 0, 0)
	}
	inode(b.ino(0), 0, 0, 0, stamp, 1, page, 1)
	inode(b.ino(1), 0100644, 0, 0, stamp, 1, 2*page, 2)
	be.PutUint32(b.ino(1)[80:], 1)
	be.PutUint32(b.ino(1)[84:], 31)
	// Reserve backing for the two allocation maps and .indirect first,
	// so the disk bitmap includes its own backing pages.
	reserved := map[int][]int{}
	for _, n := range []int{6, 5, 4} {
		pages := 2
		if n != 4 {
			pages = len(allocationMap(b.blocks, 1024, 1)) / page
		}
		for j := 0; j < pages; j++ {
			p, err := b.allocate()
			if err != nil {
				return nil, err
			}
			reserved[n] = append(reserved[n], p)
			be.PutUint32(b.ino(n)[80+j*4:], uint32(p))
		}
		inode(b.ino(n), 0100644|0x10000, 0, 0, stamp, 1, pages*page, pages)
	}
	ind := reserved[4]
	for i := 0; i < 64; i++ {
		be.PutUint32(b.pg(ind[0])[i*8:], uint32(i+1))
	}
	be.PutUint32(b.pg(ind[0])[4:], uint32(ind[0]))
	be.PutUint32(b.pg(ind[0])[520:], 1024)
	for i, p := range ind {
		be.PutUint32(b.pg(ind[1])[i*4:], uint32(p))
	}
	root := &file{Node: Node{Path: "/", Mode: 0040755, UID: 2, GID: 2, Time: stamp}, number: 2, links: 2}
	files := map[string]*file{"/": root}
	ordered := append([]Node(nil), nodes...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	number := 16
	for _, n := range ordered {
		if n.Path == "/" && n.Mode&0170000 == 0040000 {
			root.Node = n
			continue
		}
		if !strings.HasPrefix(n.Path, "/") || path.Clean(n.Path) != n.Path || strings.ContainsRune(n.Path, 0) || len(path.Base(n.Path)) > 255 || files[n.Path] != nil {
			return nil, fmt.Errorf("JFS: invalid path %q", n.Path)
		}
		parent := files[path.Dir(n.Path)]
		if parent == nil || parent.Mode&0170000 != 0040000 {
			return nil, fmt.Errorf("JFS: missing parent for %s", n.Path)
		}
		x := &file{Node: n, links: 1}
		files[n.Path] = x
		parent.children = append(parent.children, x)
		if n.Hardlink != "" {
			continue
		}
		if number >= len(b.inodes) {
			return nil, fmt.Errorf("JFS: inode table full")
		}
		x.number = number
		b.inodes[number] = true
		number++
		if n.Mode&0170000 == 0040000 {
			parent.links++
			x.links++
		}
	}
	for _, n := range ordered {
		if n.Hardlink != "" {
			x := files[n.Hardlink]
			if x == nil || x.Hardlink != "" || x.Mode&0170000 == 0040000 {
				return nil, fmt.Errorf("JFS: invalid hard link %s", n.Path)
			}
			x.links++
			files[n.Path].number = x.number
		}
	}
	if err := b.file(root, root.number, ind); err != nil {
		return nil, err
	}
	for _, n := range ordered {
		if n.Hardlink != "" || n.Path == "/" {
			continue
		}
		x := files[n.Path]
		if err := b.file(x, files[path.Dir(x.Path)].number, ind); err != nil {
			return nil, err
		}
	}
	be.PutUint32(b.pg(ind[0])[512:], uint32(b.nextIndirect))
	for i := b.nextIndirect; i < 1023; i++ {
		be.PutUint32(b.pg(ind[1])[i*4:], uint32(i+1))
	}
	for _, n := range []int{5, 6} {
		bitmap := allocationMap(b.inodes, 1024, 2)
		if n == 6 {
			bitmap = allocationMap(b.blocks, 1024, 1)
		}
		for j, p := range reserved[n] {
			copy(b.pg(p), bitmap[j*page:])
		}
	}
	return b.buf, nil
}
func (b *builder) file(f *file, parent int, ind []int) error {
	var data []byte
	typ := f.Mode & 0170000
	switch typ {
	case 0040000:
		data = directory(f, parent)
	case 0100000, 0120000:
		if f.Data != nil {
			if f.Data.Size() < 0 || f.Data.Size() > int64(len(b.buf)) {
				return fmt.Errorf("JFS: unsupported file size for %s", f.Path)
			}
			data = make([]byte, f.Data.Size())
			if len(data) > 0 {
				if _, err := f.Data.ReadAt(data, 0); err != nil {
					return err
				}
			}
		}
	case 0010000, 0020000, 0060000, 0140000:
	default:
		return fmt.Errorf("JFS: invalid mode for %s", f.Path)
	}
	d := b.ino(f.number)
	pages := (len(data) + page - 1) / page
	mode := f.Mode
	if typ == 0040000 {
		mode |= 0x10000
	}
	inode(d, mode, f.UID, f.GID, f.Time, f.links, len(data), pages)
	if typ == 0020000 || typ == 0060000 {
		be.PutUint32(d[80:], f.Device)
		return nil
	}
	if typ == 0120000 && len(data) < 48 {
		copy(d[80:], data)
		be.PutUint32(d[24:], 0)
		return nil
	}
	const pointers = page / 4
	var indirect, double []byte
	if pages > 8 {
		var err error
		indirect, err = b.indirectPage(d[112:120], ind)
		if err != nil {
			return err
		}
		if pages > pointers {
			double = indirect
		}
	}
	for i := 0; i < pages; i++ {
		if double != nil && i%pointers == 0 {
			var err error
			indirect, err = b.indirectPage(double[i/pointers*8:], ind)
			if err != nil {
				return err
			}
		}
		addr, err := b.allocate()
		if err != nil {
			return err
		}
		if i < 8 {
			be.PutUint32(d[80+i*4:], uint32(addr))
		}
		if indirect != nil {
			be.PutUint32(indirect[i%pointers*4:], uint32(addr))
		}
		copy(b.pg(addr), data[i*page:])
	}
	return nil
}

// Each indirect pointer pairs a page in the .indirect segment with its
// permanent disk address. The segment's table backs both levels.
func (b *builder) indirectPage(pointer []byte, ind []int) ([]byte, error) {
	if b.nextIndirect >= 1023 {
		return nil, fmt.Errorf("JFS: indirect table full")
	}
	addr, err := b.allocate()
	if err != nil {
		return nil, err
	}
	be.PutUint32(pointer, uint32(b.nextIndirect))
	be.PutUint32(pointer[4:], uint32(addr))
	be.PutUint32(b.pg(ind[1])[b.nextIndirect*4:], uint32(addr))
	b.nextIndirect++
	return b.pg(addr), nil
}
