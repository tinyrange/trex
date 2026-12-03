// Package ibmisave reads IBM i optical save-stream descriptors and stored sections.
package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	starfile "github.com/tinyrange/trex/storage/star"
)

const pageSize = 4096

var descriptor = []byte{0xd3, 0x61, 0xc4, 0x40, 0xd6, 0xc2, 0xd1, 0xc5, 0xc3, 0xe3, 0x40, 0xc4, 0xc5, 0xe2, 0xc3, 0xd9, 0xc9, 0xd7, 0xe3, 0xd6, 0xd9, 0x40, 0x40, 0x40}
var catalogName = []byte{0xd8, 0xe2, 0xd9, 0xc4, 0xe2, 0xe2, 0xd7, 0xc3, 0x4b, 0xf1}

type Section struct {
	LogicalSize uint32
	Address     uint64
	Data        starfile.File
}
type Object struct {
	Name                         string
	RawName                      []byte
	Group                        int
	Offset                       int64
	Type, Release, TargetRelease uint16
	DeclaredDataBlocks           uint32
	Header, Data, Trailer        starfile.File
	Sections                     []Section
}
type Archive struct {
	Profile        string
	CatalogPresent bool
	Objects        []Object
	Padding        []starfile.File
	Groups         int
}

// Names use the invariant EBCDIC identifier alphabet. Unrecognized bytes are
// escaped, not silently mapped through an assumed national CCSID.
func identifier(raw []byte) string {
	raw = bytes.TrimRight(raw, "\x40\x00")
	var b strings.Builder
	for _, c := range raw {
		switch {
		case c >= 0xc1 && c <= 0xc9:
			b.WriteByte('A' + c - 0xc1)
		case c >= 0xd1 && c <= 0xd9:
			b.WriteByte('J' + c - 0xd1)
		case c >= 0xe2 && c <= 0xe9:
			b.WriteByte('S' + c - 0xe2)
		case c >= 0x81 && c <= 0x89:
			b.WriteByte('a' + c - 0x81)
		case c >= 0x91 && c <= 0x99:
			b.WriteByte('j' + c - 0x91)
		case c >= 0xa2 && c <= 0xa9:
			b.WriteByte('s' + c - 0xa2)
		case c >= 0xf0 && c <= 0xf9:
			b.WriteByte('0' + c - 0xf0)
		case c == 0x4b:
			b.WriteByte('.')
		case c == 0x60:
			b.WriteByte('-')
		case c == 0x6d:
			b.WriteByte('_')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

// Open checks descriptor framing and section extents, never restoring objects
// or materializing their bodies. This is the 4096-byte optical descriptor form,
// not the 528-byte checksummed transport used by standalone SAVF files.
func Open(file starfile.File, maximum int) (*Archive, error) {
	return OpenProfile(file, maximum, "catalog")
}

// OpenProfile selects catalog framing explicitly. boot750 and boot540 are
// restricted to the independently inspected QGENESIST/QINTAPE initial
// descriptors of the 7.5 (4705/4705) and V5R4 (4100/4105) generations. They
// are not an arbitrary bypass for malformed or missing catalogs.
// bootProfiles maps catalog-free profiles to their release/target words.
var bootProfiles = map[string]uint32{"boot750": 0x47054705, "boot540": 0x41004105}

// BootProfile returns the catalog-free profile for a descriptor's release
// and target words, or "" when none applies.
func BootProfile(release, target uint16) string {
	for name, pair := range bootProfiles {
		if pair == uint32(release)<<16|uint32(target) {
			return name
		}
	}
	return ""
}

func OpenProfile(file starfile.File, maximum int, profile string) (*Archive, error) {
	if maximum < 1 || file.Size() < pageSize || file.Size()%pageSize != 0 {
		return nil, fmt.Errorf("ibmi_save: invalid optical stream size or limit")
	}
	bootRelease, boot := bootProfiles[profile]
	if profile != "catalog" && !boot {
		return nil, fmt.Errorf("ibmi_save: unknown profile %q", profile)
	}
	a := &Archive{Profile: profile}
	be := binary.BigEndian
	view := func(off, n int64) starfile.File { return &starfile.Slice{Base: file, Offset: off, Length: n} }
	var h [pageSize]byte
	needCatalog := true
	afterPadding := false
	sections := 0
	for off := int64(0); off < file.Size(); {
		if _, err := starfile.ReadFullAt(file, h[:], off); err != nil {
			return nil, err
		}
		if h[0] == 0x40 {
			if len(a.Padding) >= maximum {
				return nil, fmt.Errorf("ibmi_save: padding limit")
			}
			if !bytes.Equal(h[:], bytes.Repeat([]byte{0x40}, pageSize)) {
				return nil, fmt.Errorf("ibmi_save: invalid padding at %d", off)
			}
			a.Padding = append(a.Padding, view(off, pageSize))
			afterPadding = true
			off += pageSize
			continue
		}
		if be.Uint32(h[:]) != 0xffffffff || !bytes.Equal(h[0x96:0xae], descriptor) {
			return nil, fmt.Errorf("ibmi_save: invalid descriptor at %d", off)
		}
		isCatalog := bytes.HasPrefix(h[4:34], catalogName) && be.Uint16(h[34:]) == 0x19db
		if needCatalog && !isCatalog {
			if !boot || len(a.Objects) != 0 || off != 0 || be.Uint32(h[0x52:]) != bootRelease || !((identifier(h[4:34]) == "QGENESIST" && be.Uint16(h[34:]) == 0x19c1) || (identifier(h[4:34]) == "QINTAPE" && be.Uint16(h[34:]) == 0x0201)) {
				return nil, fmt.Errorf("ibmi_save: expected qualified save-group start at %d", off)
			}
			a.Groups++
			needCatalog = false
		}
		if isCatalog {
			a.CatalogPresent = true
		}
		if isCatalog && (needCatalog || afterPadding) {
			a.Groups++
			needCatalog = false
		}
		afterPadding = false
		if len(a.Objects) >= maximum {
			return nil, fmt.Errorf("ibmi_save: object limit")
		}
		// Release/target pairs select independently inspected table origins.
		release, target := be.Uint16(h[0x52:]), be.Uint16(h[0x54:])
		minimumTable := int64(0x280)
		switch {
		case release == 0x4705 && (target == 0x4705 || target == 0x3905):
		case release == 0x4600 && target == 0x4600:
		// V5R4M0 distribution media (B2924, 5722-SS1) record 4100/4105.
		case release == 0x4100 && (target == 0x4105 || target == 0x3800):
		case release == 0x3400 && target == 0x3400:
			minimumTable = 0x1e0
		default:
			return nil, fmt.Errorf("ibmi_save: unsupported descriptor release %04x/%04x at %d", release, target, off)
		}
		blocks := int64(be.Uint32(h[0xcc:]))
		length := blocks * 512
		if length < pageSize || length%pageSize != 0 || length > file.Size()-off {
			return nil, fmt.Errorf("ibmi_save: object extent outside stream at %d", off)
		}
		typ := be.Uint16(h[34:])
		headerBytes := int64(pageSize)
		if release == 0x4100 && (typ == 0x0b90 || typ == 0x0c90) {
			// RS540 database descriptors can extend their reference tables
			// into a second page. The stored segments start on the next page.
			size := int64(be.Uint32(h[0x44:]))
			if size > headerBytes {
				headerBytes = (size + pageSize - 1) &^ (pageSize - 1)
				if headerBytes > length {
					return nil, fmt.Errorf("ibmi_save: database descriptor extends outside object at %d", off)
				}
			}
		}
		count := int64(be.Uint32(h[0x64:]))
		table := int64(be.Uint64(h[0x108:])&0xffffff) - pageSize
		if count < 1 || count > int64(maximum-sections) || table < minimumTable || table > headerBytes || count*16 > headerBytes-table {
			return nil, fmt.Errorf("ibmi_save: invalid section table at %d", off)
		}
		obj := Object{Name: identifier(h[4:34]), RawName: bytes.Clone(h[4:34]), Group: a.Groups, Offset: off, Type: typ, Release: be.Uint16(h[0x52:]), TargetRelease: be.Uint16(h[0x54:]), DeclaredDataBlocks: be.Uint32(h[0xd4:]), Header: view(off, headerBytes), Data: view(off+headerBytes, length-headerBytes)}
		pos := headerBytes
		for j := int64(0); j < count; j++ {
			at := table + j*16
			var extended [16]byte
			var row []byte
			if at+16 <= pageSize {
				row = h[at : at+16]
			} else {
				if _, err := starfile.ReadFullAt(file, extended[:], off+at); err != nil {
					return nil, err
				}
				row = extended[:]
			}
			n := int64(be.Uint32(row[4:]))
			logical := be.Uint32(row)
			if n%pageSize != 0 || n > length-pos || uint64(n) > uint64(logical) {
				return nil, fmt.Errorf("ibmi_save: invalid section extent at %d", off)
			}
			obj.Sections = append(obj.Sections, Section{LogicalSize: logical, Address: be.Uint64(row[8:]), Data: view(off+pos, n)})
			pos += n
		}
		// Some original optical objects carry additional page-aligned bytes
		// outside their section table. Preserve these without interpreting them.
		obj.Trailer = view(off+pos, length-pos)
		sections += int(count)
		a.Objects = append(a.Objects, obj)
		off += length
	}
	if len(a.Objects) == 0 {
		return nil, fmt.Errorf("ibmi_save: no objects")
	}
	return a, nil
}
