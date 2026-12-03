package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/tinyrange/trex/storage"
	"golang.org/x/text/encoding/charmap"
)

// FiledObject identifies a document or folder in a system-ASP document library.
type FiledObject struct {
	Path              string
	Address, Calendar uint64
	Folder            bool
}

func documentIndexRows(name string, entries []FiledObject) ([]radixRecord, error) {
	be := binary.BigEndian
	var records []radixRecord
	for _, e := range entries {
		if e.Address == 0 || e.Address&0xffffff != 0 || e.Calendar == 0 || e.Path == "" {
			return nil, fmt.Errorf("ibmi document index: incomplete filing identity")
		}
		switch name {
		case "SWILL":
			row := be.AppendUint64(nil, e.Calendar)
			row = be.AppendUint16(row, 1)
			records = append(records, radixRecord{row[:8], row})
		case "SWFL":
			if !e.Folder {
				continue
			}
			p, err := charmap.CodePage037.NewEncoder().Bytes([]byte(e.Path))
			if err != nil || len(p) > 63 || strings.HasPrefix(e.Path, "/") || strings.HasSuffix(e.Path, "/") {
				return nil, fmt.Errorf("ibmi document index: invalid folder path %q", e.Path)
			}
			for _, inverse := range []bool{false, true} {
				// 93-byte key in a 120-byte record. The last 16 bytes
				// encode MI tags, including the pointer at offset 96.
				row := make([]byte, 136)
				start := 0
				if inverse {
					be.PutUint64(row, e.Calendar)
					start = 8
				} else {
					be.PutUint64(row[112:], e.Calendar)
				}
				copy(row[start:start+63], bytes.Repeat([]byte{0x40}, 63))
				copy(row[start:], p)
				be.PutUint16(row[94:], 0x01c6)
				be.PutUint64(row[104:], e.Address+0x1900)
				row[120] = 2
				records = append(records, radixRecord{row[:93], row})
			}
		case "SWRL": // The newly restored library has no reservations.
		default:
			return nil, fmt.Errorf("ibmi document index: unknown index %s", name)
		}
	}
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	for i := 1; i < len(records); i++ {
		if bytes.Equal(records[i-1].key, records[i].key) {
			return nil, fmt.Errorf("ibmi document index: duplicate filing key")
		}
	}
	return records, nil
}

// DocumentIndex constructs one of QDOC's 0ecd machine indexes and its
// inline associated space. Access counters and session caches start cold.
func DocumentIndex(name string, address, space, owner, library, created, updated uint64, entries []FiledObject) (storage.Reader, storage.Reader, error) {
	var description uint64
	var section uint32
	switch name {
	case "SWFL":
		description, section = 0x74000078005d0000, 0xe2e60080
	case "SWILL":
		description, section = 0x6400000a00080000, 0xe2d30400
	case "SWRL":
		description, section = 0x7c00003000090000, 0xe2d90200
	default:
		return nil, nil, fmt.Errorf("ibmi document index: unknown name %q", name)
	}
	rows, err := documentIndexRows(name, entries)
	if err != nil {
		return nil, nil, err
	}
	var nodes []byte
	if len(rows) > 0 {
		tree, err := planRadix(rows, 0, 3, len(rows) == 1)
		if err != nil {
			return nil, nil, err
		}
		nodes, err = encodeRadix(1, 5, tree)
		if err != nil {
			return nil, nil, err
		}
	}
	p, err := indexPrimary(indexLayout{address: address, space: space, owner: owner, library: library, created: created, updated: updated,
		name: cp037(name), typ: 0xecd, public: 0x40, capacity: 5, spacePages: 1, attributes: 0x20, description: description, treeFlags: 0x8c}, len(rows), nodes)
	if err != nil {
		return nil, nil, err
	}
	b := make([]byte, p.Size())
	if _, err := p.ReadAt(b, 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	be.PutUint64(b[24:], space+0x200)
	be.PutUint16(b[0x42:], 0)
	be.PutUint32(b[0x44:], PageBytes-0x200)
	be.PutUint32(b[0x7c:], 0x80000000)
	b[0xc9] = 1
	be.PutUint32(b[0x114:], 0)
	if name == "SWFL" {
		be.PutUint32(b[0x114:], uint32(len(rows)))
	}
	if name == "SWRL" {
		b[18] = 1
		be.PutUint64(b[0x438:], 0x200000000000)
		be.PutUint32(b[0x4a4:], 3*PageBytes)
		be.PutUint64(b[0x4a8:], address+2*PageBytes)
		be.PutUint64(b[0x4d8:], 0x10001e00)
		be.PutUint64(b[0x4e0:], 0x1c50001)
	}
	aux := make([]byte, PageBytes)
	be.PutUint64(aux, 0x0002000803800090)
	be.PutUint64(aux[8:], address)
	be.PutUint64(aux[16:], 1<<48)
	be.PutUint64(aux[24:], space+0x200)
	be.PutUint64(aux[0x200:], 0xc3c8020000000080)
	be.PutUint16(aux[0x329:], 0x0501)
	be.PutUint64(aux[0x3f8:], address+0xe00)
	be.PutUint32(aux[0x400:], section)
	if name == "SWRL" {
		be.PutUint16(aux[0x404:], 0x2800)
	}
	if name == "SWILL" && len(rows) > 0 {
		be.PutUint64(aux[0x420:], created)
	}
	return bytes.NewReader(b), bytes.NewReader(aux), nil
}

// DocumentSupportSegments locates the lock object, the filing system object
// and the three indexes registered in that system object's SH section.
type DocumentSupportSegments struct {
	Lock, FilingSystem, Root, FolderIndex, ReservationIndex, IdentityIndex, Library, Owner uint64
}

// DocumentControl contains one filing control object and the byte offsets of
// its tagged 16-byte MI pointers.
type DocumentControl struct {
	Data []byte
	Tags []int
}
