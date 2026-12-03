package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/tinyrange/trex/storage"
)

// ProfileUIDNodes encodes the radix-3 lookup page for RS540's two-page
// 20e6 numeric user-profile index. Its fixed-length records map the four
// UID bytes from profile +0x1e8 to the installed 0801 segment base.
func ProfileUIDNodes(profiles map[uint32]uint64) (storage.Reader, error) {
	if len(profiles) == 0 || len(profiles) > PageBytes/6 {
		return nil, fmt.Errorf("ibmi profile UID index: invalid record count")
	}
	records := make([]radixRecord, 0, len(profiles))
	be := binary.BigEndian
	for _, uid := range slices.Sorted(maps.Keys(profiles)) {
		base := profiles[uid]
		if base == 0 || base&0xffffff != 0 {
			return nil, fmt.Errorf("ibmi profile UID index: invalid address for UID %d", uid)
		}
		row := make([]byte, 16)
		row[0] = 1
		be.PutUint32(row[2:], uid)
		be.PutUint64(row[8:], base)
		records = append(records, radixRecord{key: row[:8], data: row})
	}
	// The root tests the low bit of the record class. UID records are
	// class 01 and occupy the right subtree, including in a new index.
	right, err := planRadix(records, 0, 3, false)
	if err != nil {
		return nil, err
	}
	root := &radixBranch{bit: 7, size: 6 + right.size, children: [2]*radixBranch{nil, right}}
	nodes, err := encodeRadix(1, 2, root)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(nodes), nil
}
