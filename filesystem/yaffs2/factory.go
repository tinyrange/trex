// Package yaffs2 reads the packed, little-endian 2 KiB NAND factory images
// emitted by Android's mkyaffs2image. Live NAND journal replay is a different
// format contract: updated objects and non-factory sequences are rejected.
package yaffs2

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
)

const (
	dataSize   = 2048
	pageSize   = dataSize + 64
	factorySeq = 0x1000
)

var le = binary.LittleEndian

type payload struct {
	source      storage.Reader
	start, size int64
}

func (f payload) Size() int64 { return f.size }

func (f payload) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("yaffs2: negative file offset")
	}
	n := 0
	for n < len(p) && off < f.size {
		inPage := off % dataSize
		want := min(int64(len(p)-n), dataSize-inPage, f.size-off)
		at := f.start + off/dataSize*pageSize + inPage
		got, err := f.source.ReadAt(p[n:n+int(want)], at)
		n += got
		off += int64(got)
		if int64(got) != want {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
		if err != nil && err != io.EOF {
			return n, err
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func fieldString(p []byte) string {
	if end := bytes.IndexByte(p, 0); end >= 0 {
		p = p[:end]
	}
	return string(p)
}

// ReadFactory indexes entries in the SDK's object-header/data-chunk order.
// File readers retain the source and skip the spare bytes between NAND pages.
func ReadFactory(source storage.Reader, maximumEntries int) ([]unixfs.Entry, error) {
	if source == nil || source.Size() <= 0 || source.Size()%pageSize != 0 || maximumEntries <= 0 {
		return nil, fmt.Errorf("yaffs2: invalid factory geometry or entry limit")
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(source, 0, source.Size()), 128*1024)
	page := make([]byte, pageSize)
	objects := make(map[uint32]int)
	var entries []unixfs.Entry
	for pos := int64(0); pos < source.Size(); {
		if _, err := io.ReadFull(reader, page); err != nil {
			return nil, err
		}
		pos += pageSize
		tag := page[dataSize:]
		id := le.Uint32(tag[4:])
		if len(entries) >= maximumEntries {
			return nil, fmt.Errorf("yaffs2: object limit exceeded")
		}
		if _, exists := objects[id]; exists || id == 0 || le.Uint32(tag) != factorySeq || le.Uint32(tag[8:]) != 0 || le.Uint32(tag[12:]) != 0xffff {
			return nil, fmt.Errorf("yaffs2: invalid factory object header at page %d", pos/pageSize-1)
		}
		kind, parent := le.Uint32(page), le.Uint32(page[4:])
		name := fieldString(page[10:265])
		entry := unixfs.Entry{Mode: le.Uint32(page[268:]), UID: le.Uint32(page[272:]), GID: le.Uint32(page[276:]), Mtime: le.Uint32(page[284:])}
		if id == 1 && len(entries) == 0 && parent == 1 && kind == 3 && name == "" {
			entry.Path = "."
		} else {
			i, ok := objects[parent]
			if !ok || entries[i].Mode&0170000 != unixfs.Directory || name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
				return nil, fmt.Errorf("yaffs2: invalid name or parent on object %d", id)
			}
			entry.Path = path.Join(entries[i].Path, name)
			if len(entry.Path) > 4096 {
				return nil, fmt.Errorf("yaffs2: path too long on object %d", id)
			}
		}
		mode := entry.Mode & 0170000
		switch {
		case kind == 1 && mode == unixfs.Regular:
			size := int64(le.Uint32(page[292:]))
			entry.Data = payload{source, pos, size}
			for chunk, remaining := uint32(1), size; remaining > 0; chunk++ {
				if _, err := io.ReadFull(reader, page); err != nil {
					return nil, err
				}
				pos += pageSize
				n := min(remaining, int64(dataSize))
				if le.Uint32(tag) != factorySeq || le.Uint32(tag[4:]) != id || le.Uint32(tag[8:]) != chunk || le.Uint32(tag[12:]) != uint32(n) {
					return nil, fmt.Errorf("yaffs2: invalid data tag on object %d chunk %d", id, chunk)
				}
				remaining -= n
			}
		case kind == 2 && mode == unixfs.Symlink:
			entry.Target = fieldString(page[300:459])
		case kind == 3 && mode == unixfs.Directory:
		case kind == 4:
			i, ok := objects[le.Uint32(page[296:])]
			if !ok || entries[i].Mode&0170000 != unixfs.Regular || entries[i].Hardlink {
				return nil, fmt.Errorf("yaffs2: invalid hardlink target")
			}
			target := entries[i]
			entry.Mode, entry.UID, entry.GID, entry.Mtime = target.Mode, target.UID, target.GID, target.Mtime
			entry.Target, entry.Hardlink = target.Path, true
		case kind == 5 && (mode == unixfs.Block || mode == unixfs.Character):
			dev := le.Uint32(page[460:])
			entry.Major, entry.Minor = (dev>>8)&0xfff, dev&255|(dev>>12)&0xfff00
		case kind == 5 && (mode == unixfs.FIFO || mode == unixfs.Socket):
		default:
			return nil, fmt.Errorf("yaffs2: unsupported type %d with mode %#o on object %d", kind, mode, id)
		}
		objects[id] = len(entries)
		entries = append(entries, entry)
	}
	return unixfs.Normalize(entries)
}
