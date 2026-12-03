package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

// LibraryEntry encodes the RS540 library context key and its six-byte object
// address. Names occupy 30 bytes in the object header. An internal run of
// EBCDIC blanks has a negative byte count; the trailing run has a positive one.
func LibraryEntry(objectType uint16, name []byte, address uint64) ([]byte, error) {
	if len(name) != 30 || address == 0 || address&0xffffff != 0 {
		return nil, fmt.Errorf("ibmi library: expected a 30-byte name and a segment base")
	}
	out := binary.BigEndian.AppendUint16(nil, objectType)
	for i := 0; i < len(name); {
		if name[i] != 0x40 {
			out = append(out, name[i])
			i++
			continue
		}
		start := i
		for i < len(name) && name[i] == 0x40 {
			i++
		}
		count := byte(i - start)
		if i < len(name) {
			count = -count
		}
		out = append(out, 0x40, count)
	}
	var dest [8]byte
	binary.BigEndian.PutUint64(dest[:], address)
	return append(out, dest[:6]...), nil
}

// Validate the compact name before treating it as a sort key.
func validLibraryEntry(e []byte) bool {
	if len(e) < 10 || len(e) > 53 || e[len(e)-1] != 0 || bytes.Equal(e[len(e)-6:len(e)-1], []byte{0, 0, 0, 0, 0}) {
		return false
	}
	name := e[2 : len(e)-6]
	width := 0
	for i := 0; i < len(name); i++ {
		if name[i] != 0x40 {
			width++
			continue
		}
		i++
		if i == len(name) {
			return false
		}
		count := int(int8(name[i]))
		if count == 0 || (count > 0) != (i+1 == len(name)) {
			return false
		}
		if count < 0 {
			count = -count
		}
		width += count
	}
	return width == 30
}

type LibraryIndex struct{ Control, Nodes storage.Reader }

// NewLibraryIndex builds the embedded 0401 MACHINDX base at primary +0x200
// and the radix-3 logical pages starting at +0x1000. segmentPages includes
// the host object's primary header page and any reserved growth space.
func NewLibraryIndex(segment uint64, segmentPages int, entries [][]byte) (*LibraryIndex, error) {
	if segment == 0 || segment&0xffffff != 0 || segmentPages < 2 || segmentPages > 4096 {
		return nil, fmt.Errorf("ibmi library: invalid segment geometry")
	}
	records := make([]radixRecord, len(entries))
	for i, e := range entries {
		if !validLibraryEntry(e) {
			return nil, fmt.Errorf("ibmi library: invalid name entry %d", i)
		}
		records[i] = radixRecord{key: e[:len(e)-6], data: e}
	}
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	nodes, err := buildRadix(1, segmentPages, records, false)
	if err != nil {
		return nil, err
	}
	control := machineIndexControl(segment, segmentPages, len(entries), len(nodes)/PageBytes)
	return &LibraryIndex{Control: bytes.NewReader(control), Nodes: bytes.NewReader(nodes)}, nil
}

func machineIndexControl(segment uint64, segmentPages, entries, count int) []byte {
	// Fields following this control region belong to the surrounding object.
	control := make([]byte, 0x300)
	be := binary.BigEndian
	be.PutUint32(control[4:], 0xeaea0401)
	be.PutUint64(control[8:], 0xd4c1c3c8c9d5c4e7)
	be.PutUint64(control[0x10:], uint64(entries))
	be.PutUint64(control[0x18:], uint64(entries))
	be.PutUint64(control[0x20:], uint64(segmentPages))
	be.PutUint64(control[0x28:], 1)
	be.PutUint64(control[0x38:], 0x100000000000)
	be.PutUint64(control[0x40:], 0x8880000000000000)
	be.PutUint64(control[0x48:], 0x901b000000000000)
	if count != 0 {
		be.PutUint64(control[0x80:], segment+PageBytes)
	}
	be.PutUint64(control[0x88:], uint64(count))
	be.PutUint64(control[0x90:], 0x8800000000000000)
	be.PutUint64(control[0x98:], 1)
	be.PutUint32(control[0xa0:], 0x800)
	be.PutUint32(control[0xa4:], uint32((segmentPages-count-1)*PageBytes))
	be.PutUint64(control[0xa8:], segment+uint64((count+1)*PageBytes))
	be.PutUint64(control[0xd8:], 0x8000f00)
	be.PutUint64(control[0xe0:], 0xe20001)
	be.PutUint64(control[0x100:], 1<<63)
	be.PutUint64(control[0x2c0:], segment)
	return control
}
