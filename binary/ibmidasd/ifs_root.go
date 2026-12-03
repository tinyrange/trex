package ibmidasd

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
)

// IFSRootIndex constructs QSYS/QP0FIFSINDEX, the RS540 user index for
// installed root directories. Each 80-byte key precedes sixteen data bytes
// and sixteen bytes carrying MI tags. The pointer in a type-2 record is a
// system pointer to a directory and carries the 2200 object-type code.
func IFSRootIndex(address, owner, library, created, updated, scan uint64, roots map[string]uint64) (storage.Reader, error) {
	if roots["QP0DSystem Root"] == 0 {
		return nil, fmt.Errorf("ibmi IFS: missing system root")
	}
	names := []string{"QASP01", "QASP01.HID", "QFileSvr.400", "QOpenSys", "QP0DSystem Root"}
	for name, addr := range roots {
		switch name {
		case "QASP01", "QFileSvr.400", "QOpenSys", "QP0DSystem Root":
		default:
			return nil, fmt.Errorf("ibmi IFS: unrecognized filesystem %q", name)
		}
		if addr == 0 || addr&0xffffff != 0 || addr == address || addr == owner || addr == library {
			return nil, fmt.Errorf("ibmi IFS: invalid root directory address")
		}
	}
	be := binary.BigEndian
	var rows []radixRecord
	record := func(kind uint32, name string) []byte {
		b := make([]byte, 112)
		be.PutUint32(b, kind)
		for i, c := range name {
			be.PutUint16(b[16+i*2:], uint16(c))
		}
		rows = append(rows, radixRecord{key: b[:80], data: b})
		return b
	}
	for _, name := range names {
		if roots[name] != 0 || name == "QASP01.HID" && roots["QASP01"] != 0 {
			be.PutUint32(record(1, name)[80:], 2)
		}
	}
	for _, name := range names {
		if target := roots[name]; target != 0 {
			row := record(2, name)
			be.PutUint64(row[88:], target+0x2200)
			row[96] = 4
		}
	}
	record(6, "GLOBAL_SCAN_SIGNATURE")
	be.PutUint64(record(8, "")[80:], scan)
	subtree, err := planRadix(rows, 0, 3, false)
	if err != nil {
		return nil, err
	}
	tree := &radixBranch{bit: 7, children: [2]*radixBranch{subtree, nil}, size: 6 + subtree.size}
	nodes, err := encodeRadix(1, 5, tree)
	if err != nil {
		return nil, err
	}
	return indexPrimary(indexLayout{address: address, owner: owner, library: library, created: created, updated: updated,
		name: cp037("QP0FIFSINDEX"), typ: 0xef3, public: 0x40, capacity: 5, attributes: 0xe0,
		description: 0x7400006000500000, treeFlags: 0x8c}, len(rows), nodes)
}
