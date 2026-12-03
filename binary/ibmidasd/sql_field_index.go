package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

// SQLFieldIndex builds the RS540 QADBIFLD access path for resident rows in
// insertion order. Every live terminal carries its original one-based slot
// number. Counts give the first differing key field in successive terminals.
func SQLFieldIndex(data []byte) (storage.Reader, [5]uint32, error) {
	return sqlFieldIndex(data, false)
}

func sqlFieldIndex(data []byte, logical bool) (storage.Reader, [5]uint32, error) {
	const stride = 272
	var changes [5]uint32
	if len(data) == 0 || len(data)%stride != 0 || len(data) > 1<<24 {
		return nil, changes, fmt.Errorf("ibmi field index: invalid record extent")
	}
	records := make([]radixRecord, 0, len(data)/stride)
	for off := 0; off < len(data); off += stride {
		row := data[off : off+stride]
		if row[0]&0xc0 != 0x80 {
			return nil, changes, fmt.Errorf("ibmi field index: expected a live record in slot %d", off/stride+1)
		}
		if logical {
			// QADBIREL permits repeated DBIREL, library and file keys. The
			// record number orders records within each repeated key.
			entry := make([]byte, 0, 25)
			entry = append(entry, row[56])
			entry = append(entry, row[14:34]...)
			entry = binary.BigEndian.AppendUint32(entry, uint32(1+off/stride))
			records = append(records, radixRecord{key: entry, data: entry})
			continue
		}
		entry := make([]byte, 0, 38)
		entry = append(entry, row[14:34]...)                                                    // DBILIB, DBIFIL
		entry = binary.BigEndian.AppendUint16(entry, binary.BigEndian.Uint16(row[234:])^0x8000) // DBIFMP
		entry = append(entry, row[34:44]...)                                                    // DBIFMT
		entry = binary.BigEndian.AppendUint16(entry, binary.BigEndian.Uint16(row[132:])^0x8000) // DBIPOS
		entry = binary.BigEndian.AppendUint32(entry, uint32(1+off/stride))
		records = append(records, radixRecord{key: entry[:34], data: entry})
	}
	ends := []int{10, 20, 22, 32, 34}
	blockBytes := profileBlockBytes
	if logical {
		ends = []int{1, 11, 21}
		blockBytes = 16 * PageBytes
	}
	nodes, err := growthRadixNodes(records, blockBytes)
	if err != nil {
		return nil, changes, err
	}
	changes[0] = 1
	for i := 1; i < len(records); i++ {
		for col, end := range ends {
			if !bytes.Equal(records[i-1].key[:end], records[i].key[:end]) {
				changes[col]++
				break
			}
		}
	}
	return nodes, changes, nil
}

// PopulateSQLFieldIndex binds the packed keys to a freshly built QADBIFLD
// index. The optional growth segment contains the children of the resident
// root and two spare pages for future inserts.
func PopulateSQLFieldIndex(empty, rows []byte, growthAddr uint64) ([]byte, []byte, error) {
	be := binary.BigEndian
	logical := len(empty) == 33*PageBytes && bytes.Equal(empty[36:46], cp037("QADBIREL  "))
	if !logical && (len(empty) != 5*PageBytes || !bytes.Equal(empty[36:46], cp037("QADBIFLD  "))) || be.Uint16(empty[34:]) != 0x0c90 {
		return nil, nil, fmt.Errorf("ibmi field index: invalid primary")
	}
	blockBytes := (len(empty) - PageBytes) / 2
	table := 2 * blockBytes
	longest, keyCount := uint64(38), 5
	if logical {
		longest, keyCount = 25, 3
	}
	addr := be.Uint64(empty[8:])
	if addr == 0 || (growthAddr|addr)&0xffffff != 0 || growthAddr == addr ||
		be.Uint64(empty[0x138:]) != addr+0x800 || be.Uint64(empty[0x140:]) != addr+0x610 ||
		be.Uint64(empty[0x640:]) != addr+0x690 || be.Uint64(empty[0x880:]) != addr+uint64(blockBytes) ||
		be.Uint64(empty[0x8d0:]) != addr+uint64(table) || be.Uint64(empty[0x818:]) != 0 {
		return nil, nil, fmt.Errorf("ibmi field index: invalid empty control")
	}
	nodes, changes, err := sqlFieldIndex(rows, logical)
	if err != nil {
		return nil, nil, err
	}
	base := bytes.Clone(empty)
	count := uint64(len(rows) / 272)
	blocks := uint64(nodes.Size()) / uint64(blockBytes)
	m := base[0x800:]
	be.PutUint64(m[0x10:], 1<<32|count)
	be.PutUint64(m[0x18:], count)
	be.PutUint64(m[0x58:], 1<<32|count)
	be.PutUint64(m[0xa8:], longest)
	be.PutUint64(m[0xc0:], blocks)
	m[0x130] = 1
	be.PutUint32(base[0x120:], uint32(count))
	be.PutUint32(base[0x620:], uint32(count))
	for i, n := range changes[:keyCount] {
		be.PutUint32(base[0x690+i*48+28:], n)
	}
	be.PutUint64(base[table:], addr|0x1a)
	if _, err := readFullAt(nodes, base[blockBytes:table], 0); err != nil {
		return nil, nil, err
	}
	if blocks == 1 {
		return base, nil, nil
	}
	if growthAddr == 0 {
		return nil, nil, fmt.Errorf("ibmi field index: missing growth placement")
	}
	growth, err := indexGrowthSegment(nodes, addr, 0x03b400a4, blockBytes)
	if err != nil {
		return nil, nil, err
	}
	pages := uint64(len(growth) / PageBytes)
	be.PutUint64(m[0x20:], uint64(len(empty)/PageBytes)+pages)
	be.PutUint64(m[0x88:], growthAddr+blocks*uint64(blockBytes))
	be.PutUint64(m[0x90:], uint64(blockBytes))
	be.PutUint64(m[0xd8:], 2)
	be.PutUint64(base[table+8:], growthAddr|0x1a)
	be.PutUint32(base[0x48:], uint32((uint64(len(empty)/PageBytes)+2+pages)*8))
	return base, growth, nil
}
