package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

// MachineContextNodes builds the radix-3 name index in RS540 segment 0d.
// Entries use the ordinary LibraryEntry representation of a primary object.
// In the machine context, library names have another qualifier before the
// address: zero for ordinary libraries and 0x80 for temporary libraries.
func MachineContextNodes(entries [][]byte, capacity int) (storage.Reader, error) {
	if capacity < 2 || capacity > 4096 || len(entries) == 0 {
		return nil, fmt.Errorf("ibmi machine context: invalid index geometry")
	}
	records := make([]radixRecord, len(entries))
	for i, e := range entries {
		if !validLibraryEntry(e) {
			return nil, fmt.Errorf("ibmi machine context: invalid name entry %d", i)
		}
		at := len(e) - 6
		typ := binary.BigEndian.Uint16(e)
		if typ == 0x0401 || typ == 0x04c1 {
			qualifier := byte(0)
			if typ == 0x04c1 {
				qualifier = 0x80
			}
			row := make([]byte, len(e)+1)
			copy(row, e[:at])
			row[at] = qualifier
			copy(row[at+1:], e[at:])
			e = row
			at++
		}
		records[i] = radixRecord{key: e[:at], data: e}
	}
	sort.Slice(records, func(i, j int) bool { return bytes.Compare(records[i].key, records[j].key) < 0 })
	nodes, err := buildRadix(1, capacity, records, false)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(nodes), nil
}

// BootstrapMachineContext constructs the two-page RS540 machine context.
// The supplied library records identify the primaries in the root context.
func BootstrapMachineContext(entries [][]byte, updated uint64) (storage.Reader, error) {
	const base = 0xd000000
	nodes, err := MachineContextNodes(entries, 2)
	if err != nil {
		return nil, err
	}
	head := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint64(head, 0x00010010039000b4)
	be.PutUint64(head[8:], base)
	be.PutUint16(head[16:], 1)
	be.PutUint64(head[0x18:], 0x80200000ff000000)
	be.PutUint32(head[0x20:], 0x80008100)
	be.PutUint64(head[0x48:], 0x00000010ff1c0703)
	be.PutUint64(head[0x70:], base+0x100)
	be.PutUint64(head[0x80:], updated)
	be.PutUint64(head[0xa0:], 0x0000ff1c00000000)
	be.PutUint64(head[0x100:], base+0x200)
	control := machineIndexControl(base, 2, len(entries), 1)
	be.PutUint64(control[0x48:], 0x909b000000000000)
	be.PutUint64(control[0xc8:], 0xf4904cdfc8000000)
	be.PutUint64(control[0xd0:], 0x200000003)
	be.PutUint64(control[0xf0:], 0x04d8c78100ffffff)
	copy(head[0x200:], control)
	return storage.Compose(storage.Range{Source: bytes.NewReader(head), Length: PageBytes}, storage.Range{Source: nodes, Length: nodes.Size()})
}
