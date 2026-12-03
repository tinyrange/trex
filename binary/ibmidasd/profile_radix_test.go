package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

// Look up by the bits encoded in the disk's decision words. A traversal that
// only lists terminal strings would miss a wrong bit selector or child order.
func TestProfileIndexGrowthLookups(t *testing.T) {
	var rows [][]byte
	be := binary.BigEndian
	for i := range 3000 {
		row := make([]byte, 16)
		row[0] = byte(1 + i%3)
		be.PutUint32(row[2:], uint32(i)*0x9e3779b1)
		be.PutUint16(row[7:], 0x1905)
		rows = append(rows, row)
	}
	nodes, err := ProfileIndexNodes(rows)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := starfile.ReadAll(nodes)
	if err != nil || len(raw) <= profileBlockBytes {
		t.Fatal("expected growth blocks", len(raw), err)
	}
	for _, key := range rows {
		block, at, prev, consumed := 0, 0, 0, 0
		found := false
		for depth := 0; depth < 256; depth++ {
			p := raw[block*profileBlockBytes:][:profileBlockBytes]
			word := be.Uint32(p[at:])
			op := word >> 24
			switch op >> 6 {
			case 3:
				if (word>>12)&0x1ffff != 1 {
					t.Fatal("invalid growth segment reference")
				}
				block = int(word&0xfff) / 2
				at, prev = 0, 0
				continue
			case 2:
				pair := prev ^ int(word&0x7ffff)
				if op&0x20 != 0 {
					prefix := be.Uint32(p[pair+8:])
					n := 1 + int(prefix>>21)
					off := int(prefix) & (profileBlockBytes - 1)
					if !bytes.Equal(key[consumed:consumed+n], p[off:off+n]) {
						t.Fatalf("prefix mismatch for %x", key)
					}
					consumed += n
				}
				side := key[consumed] >> (7 - ((op >> 1) & 7)) & 1
				prev, at = at, pair+4*int(side)
				continue
			case 0:
				n := 1 + int(word>>21)
				off := int(word) & (profileBlockBytes - 1)
				found = bytes.Equal(p[off:off+n], key[consumed:])
			}
			break
		}
		if !found {
			t.Fatalf("missing key %x", key)
		}
	}
}
