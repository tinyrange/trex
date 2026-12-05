// RS540 integrated file system save catalogs use five-byte offsets relative
// to the body of the 19db space. Names are counted UTF-16BE strings. Stream
// data belongs to a separate 1e01 descriptor with the ID in the LNK record.
package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/tinyrange/trex/storage/star"
)

type IFSEntry struct {
	Path      string
	Directory *IFSDirectoryAttributes
	// A directory has no stream. RawName identifies the saved stream object.
	RawName []byte
	Data    star.File

	catalog ifsCatalog
	link    uint64
	header  star.File
}

// IFSDirectoryAttributes are the saved metadata from a directory's LNK
// record in its parent. A top-level DIR without such a link has none.
type IFSDirectoryAttributes struct {
	Mode         uint32
	Owner, Group string
	Accessed     uint64
}

func ifsStatTOD(raw []byte) (uint64, error) {
	seconds, micros := binary.BigEndian.Uint32(raw), binary.BigEndian.Uint32(raw[4:])
	if micros >= 1000000 {
		return 0, fmt.Errorf("ibmi save: invalid IFS fractional timestamp")
	}
	const epoch uint64 = 0x4a2fec4c82000000
	elapsed := uint64(seconds)*1000000 + uint64(micros)
	if elapsed > (^uint64(0)-epoch)/4096 {
		return 0, fmt.Errorf("ibmi save: IFS timestamp exceeds TOD range")
	}
	return epoch + elapsed*4096, nil
}

type ifsCatalog []byte

// The PASE catalogs use stat version 4. The common fields through the
// mode, size, and timestamps retain the version 3 layout.
func supportedIFSStat(stat []byte) bool {
	version := binary.BigEndian.Uint32(stat)
	return version == 3 || version == 4
}

func (c ifsCatalog) at(offset, size uint64) ([]byte, error) {
	if offset > uint64(len(c)) || size > uint64(len(c))-offset {
		return nil, fmt.Errorf("ibmi save: IFS record exceeds catalog at %#x", offset)
	}
	return c[offset : offset+size], nil
}

func ifsOffset(b []byte) uint64 {
	return uint64(b[0])<<32 | uint64(binary.BigEndian.Uint32(b[1:]))
}

func (c ifsCatalog) name(offset uint64) (string, error) {
	header, err := c.at(offset, 4)
	if err != nil {
		return "", err
	}
	n := uint64(binary.BigEndian.Uint32(header))
	b, err := c.at(offset+4, n)
	if err != nil || n == 0 || n%2 != 0 {
		return "", fmt.Errorf("ibmi save: invalid IFS name length at %#x", offset)
	}
	units := make([]uint16, n/2)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(b[i*2:])
	}
	runes := utf16.Decode(units)
	if !slices.Equal(units, utf16.Encode(runes)) {
		return "", fmt.Errorf("ibmi save: invalid UTF-16 in IFS name")
	}
	name := string(runes)
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("ibmi save: NUL in IFS name")
	}
	return name, nil
}

// IFSEntries reads directories and ordinary stream files from RS540
// IFS catalogs. Stream contents remain views of the original archive.
func (a *Archive) IFSEntries() ([]IFSEntry, error) {
	type objectKey struct {
		group int
		name  string
	}
	streams := map[objectKey]Object{}
	for _, o := range a.Objects {
		if o.Type == 0x1e01 {
			k := objectKey{o.Group, string(o.RawName)}
			if _, ok := streams[k]; ok {
				return nil, fmt.Errorf("ibmi save: duplicate IFS stream descriptor")
			}
			streams[k] = o
		}
	}
	var result []IFSEntry
	for _, o := range a.Objects {
		if o.Type != 0x19db || o.Release != 0x4100 || len(o.Sections) != 1 {
			continue
		}
		s := o.Sections[0]
		if s.Data == nil || s.Data.Size() < 0x100+52 {
			return nil, fmt.Errorf("ibmi save: short catalog section")
		}
		var h [32]byte
		if _, err := star.ReadFullAt(s.Data, h[:], 0); err != nil {
			return nil, err
		}
		offset := binary.BigEndian.Uint64(h[24:]) - s.Address
		// Agreements have an inline body. The PASE product saves put the
		// same catalog records in the data space's first full page.
		if offset != 0x100 && offset != pageSize {
			continue
		}
		var pre [52]byte
		if _, err := star.ReadFullAt(s.Data, pre[:], int64(offset)); err != nil {
			return nil, err
		}
		if !bytes.Equal(pre[42:47], []byte{0xc8, 0xc4, 0xd9, 0, 7}) {
			continue
		}
		if s.Data.Size() > 1<<24 {
			return nil, fmt.Errorf("ibmi save: oversized IFS catalog")
		}
		body, err := star.ReadAll(&star.Slice{Base: s.Data, Offset: int64(offset), Length: s.Data.Size() - int64(offset)})
		if err != nil {
			return nil, err
		}
		entries, err := ifsCatalog(body).entries(func(id []byte) (*star.Slice, error) {
			obj, ok := streams[objectKey{o.Group, string(id)}]
			if !ok {
				return nil, fmt.Errorf("ibmi save: IFS stream descriptor missing for %x", id)
			}
			return ifsStreamData(obj.Sections)
		})
		if err != nil {
			return nil, err
		}
		result = append(result, entries...)
	}
	return result, nil
}

func ifsStreamData(sections []Section) (*star.Slice, error) {
	if len(sections) == 0 || len(sections) > 2 {
		return nil, fmt.Errorf("ibmi save: unsupported IFS stream section count %d", len(sections))
	}
	data := sections[0].Data
	if data == nil || data.Size() < pageSize {
		return nil, fmt.Errorf("ibmi save: truncated stream file header")
	}
	if len(sections) == 2 {
		// The product saves attach a 0028 auxiliary space. Its qualifier
		// names the primary; the file bytes still follow the primary header.
		aux := sections[1].Data
		var header [16]byte
		if aux == nil || aux.Size() < pageSize {
			return nil, fmt.Errorf("ibmi save: truncated IFS auxiliary space")
		}
		if _, err := star.ReadFullAt(aux, header[:], 0); err != nil {
			return nil, err
		}
		be := binary.BigEndian
		if be.Uint16(header[:]) != 0x28 || be.Uint32(header[4:]) != 0x039000a4 || be.Uint64(header[8:]) != sections[0].Address {
			return nil, fmt.Errorf("ibmi save: inconsistent IFS auxiliary space")
		}
	}
	var size [8]byte
	if _, err := star.ReadFullAt(data, size[:], 0x298); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint64(size[:])
	if n > uint64(data.Size()-pageSize) {
		return nil, fmt.Errorf("ibmi save: truncated IFS stream data")
	}
	return &star.Slice{Base: data, Offset: pageSize, Length: int64(n)}, nil
}

func (c ifsCatalog) entries(stream func([]byte) (*star.Slice, error)) ([]IFSEntry, error) {
	var result []IFSEntry
	visited := map[uint64]bool{}
	directories := map[string]*IFSDirectoryAttributes{}
	for d := ifsOffset(c[47:]); d != 0; {
		dir, err := c.at(d, 29)
		if err != nil {
			return nil, err
		}
		if visited[d] || !bytes.Equal(dir[:5], []byte{0xc4, 0xc9, 0xd9, 0, 4}) {
			return nil, fmt.Errorf("ibmi save: invalid IFS directory chain at %#x", d)
		}
		visited[d] = true
		dirname, err := c.name(ifsOffset(dir[15:]))
		if err != nil {
			return nil, err
		}
		if !path.IsAbs(dirname) || path.Clean(dirname) != dirname {
			return nil, fmt.Errorf("ibmi save: invalid IFS directory name %q", dirname)
		}
		result = append(result, IFSEntry{Path: dirname})
		next := ifsOffset(dir[10:])
		for range binary.BigEndian.Uint32(dir[25:]) {
			ln, err := c.at(next, 50)
			if err != nil {
				return nil, err
			}
			if next == 0 || visited[next] || !bytes.Equal(ln[:5], []byte{0xd3, 0xd5, 0xd2, 0, 9}) {
				return nil, fmt.Errorf("ibmi save: invalid IFS link chain at %#x", next)
			}
			visited[next] = true
			name, err := c.name(ifsOffset(ln[10:]) + 5)
			if err != nil {
				return nil, err
			}
			if name == "." || name == ".." || strings.Contains(name, "/") {
				return nil, fmt.Errorf("ibmi save: invalid IFS link name %q", name)
			}
			attrs, err := c.at(ifsOffset(ln[30:]), 40)
			if err != nil {
				return nil, err
			}
			kind := binary.BigEndian.Uint16(attrs[38:])
			ref := ifsOffset(ln[40:])
			switch kind {
			case 0x2201:
				if ref != 0 {
					return nil, fmt.Errorf("ibmi save: unexpected stream descriptor on IFS directory")
				}
				stat, err := c.at(ifsOffset(ln[20:]), 0x98)
				if err != nil {
					return nil, err
				}
				security, err := c.at(ifsOffset(ln[15:]), 66)
				if err != nil {
					return nil, err
				}
				mode := binary.BigEndian.Uint32(attrs[16:])
				if !supportedIFSStat(stat) || binary.BigEndian.Uint32(security) != 1 || mode&0xf000 != 0x4000 || mode != binary.BigEndian.Uint32(stat[0x40:]) {
					return nil, fmt.Errorf("ibmi save: inconsistent directory attributes for %s", name)
				}
				accessed, err := ifsStatTOD(stat[0x28:])
				if err != nil {
					return nil, err
				}
				directories[path.Join(dirname, name)] = &IFSDirectoryAttributes{Mode: mode, Owner: textIdentifier(attrs[20:30]), Group: textIdentifier(security[0x38:0x42]), Accessed: accessed}
			case 0x1e01:
				if ref == 0 {
					return nil, fmt.Errorf("ibmi save: missing IFS stream reference")
				}
				record, err := c.at(ref, 36)
				if err != nil {
					return nil, err
				}
				if binary.BigEndian.Uint32(record) != 1 || binary.BigEndian.Uint16(record[4:]) != 0x1e01 {
					return nil, fmt.Errorf("ibmi save: unsupported IFS link descriptor")
				}
				data, err := stream(record[6:])
				if err != nil {
					return nil, err
				}
				result = append(result, IFSEntry{Path: path.Join(dirname, name), RawName: bytes.Clone(record[6:]), Data: data, catalog: c, link: next, header: data.Base})
			default:
				return nil, fmt.Errorf("ibmi save: unsupported IFS link type %#04x", kind)
			}
			next = ifsOffset(ln[5:])
		}
		if next != 0 {
			return nil, fmt.Errorf("ibmi save: IFS directory link count mismatch")
		}
		d = ifsOffset(dir[5:])
	}
	for i := range result {
		if result[i].Data == nil {
			result[i].Directory = directories[result[i].Path]
		}
	}
	return result, nil
}
