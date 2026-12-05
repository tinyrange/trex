package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tinyrange/trex/storage"
)

const (
	ifsLinkTableOffset      = 0xc20
	ifsLinkSectionOffset    = 0xcd0
	ifsFirstLinkOffset      = 0xda0
	ifsLinkWidth            = 0x130
	ifsInitialDirectorySize = 2 * PageBytes
	ifsDirectoryGrowth      = 4 * PageBytes
	ifsMaxDirectorySize     = (1 << 24) - ifsDirectoryGrowth
	// MaxIFSDirectoryEntries bounds the inline table to its first segment.
	MaxIFSDirectoryEntries = (ifsMaxDirectorySize-ifsFirstLinkOffset)/ifsLinkWidth - 2
)

func ifsDirectorySize(entries int) (int, error) {
	// The inline section starts with two implicit links.
	if entries < 0 || entries > MaxIFSDirectoryEntries {
		return 0, fmt.Errorf("ibmi IFS: directory exceeds the inline section")
	}
	required := ifsFirstLinkOffset + (entries+2)*ifsLinkWidth
	if required <= ifsInitialDirectorySize {
		return ifsInitialDirectorySize, nil
	}
	// Expanded RS540 tables grow in four-page increments. A link can
	// span a page boundary and keeps its address relative to the segment.
	return (required + ifsDirectoryGrowth - 1) &^ (ifsDirectoryGrowth - 1), nil
}

// IFSDirectoryLinkTable encodes the inline link table of an ordinary RS540
// 2201 directory, starting at offset 0xc20 of the directory segment.
func IFSDirectoryLinkTable(directory, parent uint64, entries [][]byte) (storage.Reader, error) {
	return ifsDirectoryLinkTable(directory, parent, entries, nil)
}

func ifsDirectoryLinkTable(directory, parent uint64, entries [][]byte, dot []byte) (storage.Reader, error) {
	const table, section, first, width = ifsLinkTableOffset, ifsLinkSectionOffset, ifsFirstLinkOffset, ifsLinkWidth
	if directory == 0 || parent == 0 || (directory == parent) != (dot != nil) || (directory|parent)&0xffffff != 0 {
		return nil, fmt.Errorf("ibmi IFS: invalid directory placement")
	}
	end, err := ifsDirectorySize(len(entries))
	if err != nil {
		return nil, err
	}
	body := make([]byte, end-table)
	be := binary.BigEndian
	copy(body, []byte{0xd3, 0xc9, 0xd5, 0xd2, 0x40, 0xe3, 0xc1, 0xc2, 0xd3, 0xc5, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}) // LINK TABLE
	be.PutUint64(body[16:], directory+section)
	be.PutUint64(body[24:], directory+section)
	sect := body[section-table:]
	copy(sect, []byte{0xe3, 0xc1, 0xc2, 0xd3, 0xc5, 0x40, 0xe2, 0xc5, 0xc3, 0xe3, 0xc9, 0xd6, 0xd5, 0x40, 0x40, 0x40}) // TABLE SECTION
	be.PutUint32(sect[0x18:], ifsInitialDirectorySize)
	be.PutUint32(sect[0x1c:], uint32(end))
	be.PutUint16(sect[0x20:], 0x1901)
	be.PutUint32(sect[0x30:], uint32((end-first)/width-1))
	be.PutUint32(sect[0x34:], 0xd787)
	count := uint32(len(entries) + 2)
	be.PutUint32(sect[0x38:], count)
	be.PutUint32(sect[0x3c:], 0xffffffff)
	be.PutUint32(sect[0x40:], 1)
	be.PutUint32(sect[0x44:], count)
	for i, address := range []uint64{directory, parent} {
		r := body[first-table+i*width:][:width]
		be.PutUint64(r, address)
		be.PutUint16(r[8:], '.')
		r[0x4b] = 0x80
		if i == 1 {
			be.PutUint16(r[10:], '.')
			r[0x4b] = 0x40
		}
		be.PutUint16(r[0x4e:], 0x2201)
		be.PutUint32(r[0x50:], uint32(2*(i+1)))
		be.PutUint32(r[0x54:], 1200)
		copy(r[0x58:], []byte{0xe4, 0xe2, 0xc5, 0xd5, 0xe4}) // USENU
		be.PutUint32(r[0xcc:], 0x00800000)
		be.PutUint32(r[0x12c:], 0x8000)
	}
	if dot != nil {
		copy(body[first-table:first-table+width], dot)
	}
	seen := map[string]bool{"\x00.": true, "\x00.\x00.": true}
	for i, r := range entries {
		offset := first + (i+2)*width
		if len(r) != width {
			return nil, fmt.Errorf("ibmi IFS: invalid directory entry length")
		}
		target := be.Uint64(r)
		kind, n := be.Uint16(r[0x4e:]), be.Uint32(r[0x50:])
		if target == 0 || target&0xffffff != 0 || (kind != 0x1e01 && kind != 0x2201) || n == 0 || n > 64 || n%2 != 0 ||
			be.Uint32(r[0x54:]) != 1200 || be.Uint64(r[0x118:]) != directory+uint64(offset) || be.Uint64(r[0x120:]) != directory+uint64(offset) {
			return nil, fmt.Errorf("ibmi IFS: inconsistent short-name link in slot %d", i+2)
		}
		name := string(r[8 : 8+n])
		if seen[name] {
			return nil, fmt.Errorf("ibmi IFS: duplicate directory link name")
		}
		seen[name] = true
		copy(body[offset-table:], r)
	}
	return bytes.NewReader(body), nil
}

// IFSDirectoryPlacement identifies an ordinary, QSYS-owned installation
// directory in the RS540 root filesystem. Children counts subdirectories.
// Entries includes all ordinary links and determines the initial allocation.
type IFSDirectoryPlacement struct {
	Name                                 string
	Address, Slot, Filesystem            uint64
	FileNumber, Children, Mode           uint32
	Created, Changed, Modified, Accessed uint64
	Entries                              uint32
}

// NewIFSDirectoryLink constructs the US English, CCSID 37 directory entry
// created with *PUBLIC *USE on a fresh RS540 installation.
func NewIFSDirectoryLink(p IFSDirectoryPlacement) ([]byte, error) {
	return ifsDirectoryLink(p, false)
}

func ifsDirectoryLink(p IFSDirectoryPlacement, root bool) ([]byte, error) {
	if !utf8.ValidString(p.Name) || p.Name == "" || (p.Name == ".") != root || p.Name == ".." || strings.ContainsAny(p.Name, "/\x00") {
		return nil, fmt.Errorf("ibmi IFS: invalid directory name")
	}
	name := utf16.Encode([]rune(p.Name))
	if len(name) > 32 || p.Address == 0 || p.Address&0xffffff != 0 || p.Slot&^uint64(0xffffff) == 0 ||
		(p.Address == p.Slot&^uint64(0xffffff)) != root || p.Slot&15 != 0 ||
		(root && p.Slot&0xffffff != 0xda0) || (!root && p.Slot&0xffffff < 0x1000) ||
		p.Filesystem == 0 || p.FileNumber == 0 || (p.Entries != 0 && p.Entries < p.Children) {
		return nil, fmt.Errorf("ibmi IFS: invalid inline directory placement")
	}
	size, err := ifsDirectorySize(int(max(p.Entries, p.Children)))
	if err != nil {
		return nil, err
	}
	row := make([]byte, 0x130)
	be := binary.BigEndian
	be.PutUint64(row, p.Address)
	for i, unit := range name {
		be.PutUint16(row[8+i*2:], unit)
	}
	be.PutUint16(row[0x4e:], 0x2201)
	be.PutUint32(row[0x50:], uint32(len(name)*2))
	be.PutUint32(row[0x54:], 1200)
	copy(row[0x58:], cp037("USENU"))
	be.PutUint64(row[0x60:], p.Changed)
	be.PutUint64(row[0x68:], p.Created)
	be.PutUint64(row[0x70:], p.Modified)
	be.PutUint64(row[0x78:], p.Accessed)
	be.PutUint64(row[0x80:], uint64(size))
	mode := p.Mode
	if mode == 0 {
		mode = 0x45c5
	}
	if mode != 0x41c5 && mode != 0x45c5 {
		return nil, fmt.Errorf("ibmi IFS: unsupported initial *USE directory mode %#x", mode)
	}
	be.PutUint32(row[0x9c:], mode)
	copy(row[0xa0:], cp037("          "))
	be.PutUint64(row[0xaa:], p.Created)
	row[0xb4] = 8
	be.PutUint32(row[0xcc:], 37)
	be.PutUint64(row[0xd0:], uint64(size))
	be.PutUint32(row[0xe0:], p.FileNumber)
	be.PutUint64(row[0xe4:], p.Filesystem)
	if mode == 0x45c5 {
		be.PutUint32(row[0xf0:], 0x38100028)
	}
	be.PutUint32(row[0xf4:], p.Children+2)
	be.PutUint32(row[0xf8:], 0x80000000)
	copy(row[0x104:], cp037("QSYS      *SYSVAL   "))
	be.PutUint64(row[0x118:], p.Slot)
	be.PutUint64(row[0x120:], p.Slot)
	be.PutUint32(row[0x12c:], 0x8000)
	if root {
		row[0x4b] = 0x80
		row[0x88] = 0x10
		be.PutUint32(row[0x9c:], 0x45c7)
		be.PutUint32(row[0xf0:], 0xff1c0038)
	}
	return row, nil
}

// NewIFSDirectory constructs an ordinary RS540 directory with
// a creation recorder. Its parent link supplies the UTF-16 name, filesystem
// identity and timestamps. Journal and vnode are local installation bindings.
func NewIFSDirectory(link []byte, entries [][]byte, owner, journal, vnode uint64, public uint16) (storage.Reader, error) {
	return newIFSDirectory(link, entries, owner, journal, vnode, public, "")
}

// NewIFSSystemRoot constructs the two-page QP0DSystem Root directory. Its
// primary metadata lives in the dot row and its creation has no parent.
func NewIFSSystemRoot(address, owner, filesystem, created uint64, entries [][]byte) (storage.Reader, error) {
	return newIFSRoot(address, owner, filesystem, created, entries, false)
}

// NewIFSOpenSysRoot constructs the independent case-sensitive QOpenSys root.
func NewIFSOpenSysRoot(address, owner, filesystem, created uint64, entries [][]byte) (storage.Reader, error) {
	return newIFSRoot(address, owner, filesystem, created, entries, true)
}

func newIFSRoot(address, owner, filesystem, created uint64, entries [][]byte, openSys bool) (storage.Reader, error) {
	var children uint32
	for _, row := range entries {
		if len(row) != 0x130 {
			return nil, fmt.Errorf("ibmi IFS: invalid root directory entry")
		}
		if binary.BigEndian.Uint16(row[0x4e:]) == 0x2201 {
			children++
		}
	}
	name, number := "QP0DSystem ", uint32(0x15)
	if openSys {
		name, number = "QOpenSys", 0x16
	}
	link, err := ifsDirectoryLink(IFSDirectoryPlacement{Name: ".", Address: address, Slot: address + 0xda0, FileNumber: number,
		Filesystem: filesystem, Created: created, Changed: created, Modified: created, Accessed: created,
		Children: children, Entries: uint32(len(entries))}, true)
	if err != nil {
		return nil, err
	}
	if openSys {
		binary.BigEndian.PutUint32(link[0xf8:], 0x88008000)
	}
	return newIFSDirectory(link, entries, owner, 0, 0, 0xff1c, name)
}

func newIFSDirectory(link []byte, entries [][]byte, owner, journal, vnode uint64, public uint16, rootName string) (storage.Reader, error) {
	be := binary.BigEndian
	root := rootName != ""
	if len(link) != 0x130 || owner == 0 || owner&0xffffff != 0 || journal&15 != 0 || vnode&15 != 0 {
		return nil, fmt.Errorf("ibmi IFS: invalid directory bindings")
	}
	addr, slot := be.Uint64(link), be.Uint64(link[0x118:])
	parent := slot &^ uint64(0xffffff)
	n := be.Uint32(link[0x50:])
	if be.Uint16(link[0x4e:]) != 0x2201 || n == 0 || n > 64 || n%2 != 0 || be.Uint32(link[0x54:]) != 1200 ||
		slot != be.Uint64(link[0x120:]) || slot&15 != 0 || (!root && slot&0xffffff < 0x1000) {
		return nil, fmt.Errorf("ibmi IFS: invalid containing directory link")
	}
	var dot []byte
	if root {
		dot = link
	}
	table, err := ifsDirectoryLinkTable(addr, parent, entries, dot)
	if err != nil {
		return nil, err
	}
	h := make([]byte, 0xc20)
	size := int64(len(h)) + table.Size()
	if be.Uint64(link[0x80:]) != uint64(size) || be.Uint64(link[0xd0:]) != uint64(size) {
		return nil, fmt.Errorf("ibmi IFS: directory allocation differs from its parent link")
	}
	be.PutUint16(h, 1)
	be.PutUint16(h[2:], uint16(size/512))
	be.PutUint32(h[4:], 0x039000b4)
	be.PutUint64(h[8:], addr)
	be.PutUint32(h[0x10:], 0x00010100)
	be.PutUint64(h[0x18:], 0x80200000ff000000)
	be.PutUint32(h[0x20:], 0x818c2201)
	if root {
		for i, c := range rootName {
			be.PutUint16(h[0x24+i*2:], uint16(c))
		}
	} else {
		copy(h[0x24:0x3a], link[8:8+n])
	}
	copy(h[0x3a:0x3e], link[0xe4:0xe8])
	be.PutUint32(h[0x3e:], 0x15)
	if root {
		copy(h[0x3e:0x42], link[0xe0:0xe4])
	}
	be.PutUint32(h[0x48:], uint32(size/512))
	be.PutUint16(h[0x4c:], public)
	be.PutUint16(h[0x4e:], 1)
	created := be.Uint64(link[0x68:])
	be.PutUint64(h[0x50:], created)
	be.PutUint64(h[0x58:], owner)
	be.PutUint16(h[0x78:], 2)
	copy(h[0x80:0x88], link[0x60:0x68])
	be.PutUint64(h[0x88:], journal)
	be.PutUint64(h[0xa0:], 0x0000ff1c00000001)
	h[0xc8] = 0xe0
	be.PutUint32(h[0xd0:], 0x221)
	be.PutUint64(h[0xd8:], vnode)
	be.PutUint64(h[0xe8:], slot)
	be.PutUint16(h[0xf0:], 1)
	copy(h[0x200:], cp037("DIRECTORY OBJECT"))
	h[0x210] = 0x80
	for i, off := range []uint64{0x800, 0x960, 0xc20, 0x720} {
		be.PutUint64(h[0x218+i*8:], addr+off)
	}
	be.PutUint16(h[0x280:], 0x0540)
	be.PutUint64(h[0x2b0:], created)
	copy(h[0x720:], cp037("RARE RECORDER   "))
	copy(h[0x740:], cp037("CRT"))
	// Recorder times are six packed decimal bytes, YYMMDDhhmmss in UTC.
	const epoch = 0x4a2fec4c82000000
	t := time.UnixMicro(int64(created>>12) - int64(epoch>>12)).UTC()
	for i, x := range []int{t.Year() % 100, int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second()} {
		h[0x744+i] = byte((x/10)<<4 | x%10)
	}
	be.PutUint16(h[0x74a:], 0x0540)
	be.PutUint32(h[0x74c:], 1)
	if root {
		h[0x210] |= 0x40
	} else {
		be.PutUint64(h[0x750:], parent)
	}
	h[0x75c] = 0x90
	copy(h[0x800:], cp037("ASSOCIATED OBJECT LIST"))
	copy(h[0x960:], cp037("COMMON RECORDER "))
	be.PutUint32(h[0x974:], 0xffffffff)
	return storage.Compose(storage.Range{Source: bytes.NewReader(h), Length: int64(len(h))},
		storage.Range{Source: table, Length: table.Size()})
}
