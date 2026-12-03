// Package sunbar reads Sun386i BAR archives as described in the SunOS 4.0.1
// Sun386i man Pages Supplement, bar(5). All offsets refer to 512-byte blocks.
package sunbar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/tinyrange/trex/archive/compressed"
	"github.com/tinyrange/trex/storage"
)

const block = 512

type Entry struct {
	Path, Target                     string
	Mode, UID, GID, Modified, Device uint32
	Hardlink                         bool
	Data                             storage.Reader
}

func field(b []byte) string {
	s, _, _ := bytes.Cut(b, []byte{0})
	return string(s)
}

func number(b []byte, base int, bits int) (uint64, error) {
	s := strings.TrimSpace(field(b))
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, base, bits)
}

func names(b []byte) (string, string, error) {
	name, rest, ok := bytes.Cut(b, []byte{0})
	if !ok || len(name) == 0 {
		return "", "", errors.New("missing pathname")
	}
	return string(name), field(rest), nil
}

func header(b []byte) (Entry, int64, error) {
	var e Entry
	check, err := number(b[48:56], 8, 32)
	if err != nil {
		return e, 0, err
	}
	sum := uint64(8 * ' ')
	for i, v := range b {
		if i < 48 || i >= 56 {
			sum += uint64(v)
		}
	}
	if sum != check {
		return e, 0, fmt.Errorf("header checksum %o, want %o", sum, check)
	}
	e.Path, e.Target, err = names(b[84:])
	if err != nil {
		return e, 0, err
	}
	for i, f := range []*uint32{&e.Mode, &e.UID, &e.GID} {
		v, err := number(b[8*i:8*i+8], 8, 16)
		if err != nil {
			return e, 0, err
		}
		*f = uint32(v)
	}
	mtime, err := number(b[36:48], 8, 32)
	if err != nil {
		return e, 0, err
	}
	e.Modified = uint32(mtime)
	// The regular-file type bit is omitted. BAR likewise represents a
	// symlink as 020000 with a link target following its pathname.
	switch {
	case e.Mode&0170000 == 0 && b[64] == '1' && e.Target != "":
		e.Hardlink = true
	case e.Mode&0170000 == 0020000 && b[64] == '2' && e.Target != "":
		e.Mode = e.Mode&07777 | 0120000
	case e.Mode&0170000 == 0:
		e.Mode |= 0100000
	case e.Mode&0170000 == 0020000 || e.Mode&0170000 == 0060000:
		dev, err := number(b[56:64], 8, 32)
		if err != nil {
			return e, 0, err
		}
		e.Device = uint32(dev)
	}
	// Historic writers reuse headers. Bytes after a non-link pathname
	// can still contain the target of an earlier link.
	if !e.Hardlink && e.Mode&0170000 != 0120000 {
		e.Target = ""
	}
	if e.Hardlink && e.Mode&0170000 == 0 {
		e.Mode |= 0100000
	}
	if e.Mode&0170000 != 0100000 || e.Hardlink {
		return e, 0, nil
	}
	n, err := number(b[24:36], 8, 48)
	return e, int64(n), err
}

// Read returns entries in archive order. A file spanning volumes borrows the
// discontiguous payload ranges, excluding each intervening volume header.
func Read(volumes []storage.Reader, maximum int64) ([]Entry, error) {
	if len(volumes) == 0 || maximum < 1 {
		return nil, errors.New("bar: expected volumes and a positive output limit")
	}
	var ranges []storage.Range
	var id, date string
	var decompress bool
	actualHeaders := make(map[int64]bool)
	var total int64
	for i, v := range volumes {
		var h [block]byte
		if v == nil || v.Size() < block || v.Size()%block != 0 {
			return nil, fmt.Errorf("bar: invalid volume %d", i+1)
		}
		if _, err := v.ReadAt(h[:], 0); err != nil {
			return nil, err
		}
		n, err := number(h[67:71], 10, 16)
		if err != nil || n != uint64(i+1) || h[65] != 'V' || h[66] != 0 {
			return nil, fmt.Errorf("bar: invalid volume header %d", i+1)
		}
		if i == 0 {
			id, date, decompress = field(h[84:]), field(h[72:84]), h[71] == '1'
		}
		if field(h[84:]) != id || field(h[72:84]) != date || (h[71] == '1') != decompress {
			return nil, fmt.Errorf("bar: mixed archive at volume %d", i+1)
		}
		skip, err := number(h[24:36], 8, 48)
		if err != nil || skip%block != 0 || i == 0 && skip != 0 {
			return nil, fmt.Errorf("bar: invalid continuation on volume %d", i+1)
		}
		size := v.Size() - block
		if size > math.MaxInt64-total {
			return nil, errors.New("bar: volume sizes overflow")
		}
		if int64(skip) <= size {
			actualHeaders[total+int64(skip)] = true
		}
		ranges = append(ranges, storage.Range{Source: v, Offset: block, Length: size})
		total += size
	}
	stream, err := storage.Compose(ranges...)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	var h, zero [block]byte
	for off := int64(0); off <= stream.Size()-block; {
		delete(actualHeaders, off)
		if _, err := stream.ReadAt(h[:], off); err != nil {
			return nil, err
		}
		if h == zero {
			if stream.Size()-off < 2*block {
				return nil, io.ErrUnexpectedEOF
			}
			if _, err := stream.ReadAt(h[:], off+block); err != nil {
				return nil, err
			}
			if h != zero || len(actualHeaders) != 0 {
				return nil, errors.New("bar: invalid end or volume continuation")
			}
			return entries, nil
		}
		entry, size, err := header(h[:])
		if err != nil {
			return nil, fmt.Errorf("bar: header at %#x: %w", off, err)
		}
		off += block
		if size > stream.Size()-off {
			return nil, fmt.Errorf("bar: truncated %q", entry.Path)
		}
		if entry.Mode&0170000 == 0100000 && !entry.Hardlink {
			entry.Data = io.NewSectionReader(stream, off, size)
			if decompress && size >= 3 {
				var magic [2]byte
				if _, err := entry.Data.ReadAt(magic[:], 0); err != nil {
					return nil, err
				}
				if magic == [2]byte{0x1f, 0x9d} {
					entry.Data, err = compressed.Open(entry.Data, "compress", maximum)
					if err != nil {
						return nil, fmt.Errorf("bar: %q: %w", entry.Path, err)
					}
				}
			}
			if entry.Data.Size() > maximum {
				return nil, fmt.Errorf("bar: decoded size exceeds limit at %q", entry.Path)
			}
			maximum -= entry.Data.Size()
		}
		entries = append(entries, entry)
		off += storage.Align(size, block)
	}
	return nil, io.ErrUnexpectedEOF
}
