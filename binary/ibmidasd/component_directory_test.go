package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestConstructComponentDirectory(t *testing.T) {
	const segment, index = uint64(0x8020800001000000), uint64(0x802080c001000000)
	for _, n := range []int{1, 64, 65, 18000} {
		be := binary.BigEndian
		source := make([]byte, 40*n)
		for i := 0; i < n; i++ {
			// Non-media fixtures include a long common prefix as well as
			// keys on both sides of the high address bit.
			k := uint64(i)<<12 | (uint64(i&1) << 63) | 0x0102030400000000
			slot := source[(n-i-1)*40:][:40]
			be.PutUint64(slot, k|0x443)
			be.PutUint16(slot[16:], 1)
			be.PutUint32(slot[18:], uint32(2000+i))
			slot[22], slot[23] = 11, 0x40
		}
		d, err := NewComponentDirectory(segment, index, 0x2908, bytes.NewReader(source))
		if err != nil {
			t.Fatalf("%d entries: %v", n, err)
		}
		bp := make([]byte, d.Index.Size()+PageBytes)
		if _, err := d.Index.ReadAt(bp[PageBytes:], 0); err != nil {
			t.Fatal(err)
		}
		numLeaves := int(d.Leaves.Size() / PageBytes)
		if numLeaves != (n+63)/64 || int(be.Uint64(bp[PageBytes+0x18:])) != numLeaves {
			t.Fatal("directory counts")
		}
		var prev uint64
		for i := 0; i < numLeaves; i++ {
			var raw [PageBytes]byte
			if _, err := d.Leaves.ReadAt(raw[:], int64(i*PageBytes)); err != nil {
				t.Fatal(err)
			}
			leaf, err := ReadComponentLeaf(bytes.NewReader(raw[:]))
			if err != nil || leaf.Previous != prev || leaf.HeaderCount != 1 {
				t.Fatalf("leaf %d: %v", i, err)
			}
			prev = segment + uint64((16+i)*PageBytes)
			key := leaf.Entries[0].Key &^ 0xfff
			fence := testLookupComponentKey(t, bp, key)
			if fence != (componentFence{key, prev, 1}) {
				t.Fatalf("unexpected fence %#v for %#x", fence, key)
			}
		}
	}
}

func testLookupComponentKey(t *testing.T, pages []byte, key uint64) componentFence {
	t.Helper()
	be := binary.BigEndian
	at := int(be.Uint64(pages[PageBytes+0x80:]) & 0xffffff)
	prev := at
	var keyBytes [8]byte
	be.PutUint64(keyBytes[:], key)
	consumed := 0
	text := func(at int) []byte {
		n := int(pages[at]) + 1
		offset := (at &^ 0xffff) | int(be.Uint16(pages[at+1:]))
		return pages[offset : offset+n]
	}
	for steps := 0; steps < 80; steps++ {
		op := pages[at]
		arg := int(be.Uint16(pages[at+1:]))
		switch op & 0xc0 {
		case 0x80:
			pair := prev ^ arg
			if op&0x10 == 0 {
				prefix := text(pair + 6)
				if consumed+len(prefix) > 8 || !bytes.Equal(prefix, keyBytes[consumed:consumed+len(prefix)]) {
					t.Fatalf("unexpected shared prefix at %#x", at)
				}
				consumed += len(prefix)
			}
			prev, at = at, pair
			if keyBytes[consumed]&(0x80>>(op&7)) != 0 {
				at += 3
			}
		case 0xc0:
			at = arg << 8
			prev = at
		default:
			txt := text(at)
			if len(txt) != 18-consumed || !bytes.Equal(txt[:8-consumed], keyBytes[consumed:]) {
				t.Fatalf("bad terminal at %#x", at)
			}
			return componentFence{key, be.Uint64(txt[8-consumed:]), be.Uint16(txt[16-consumed:])}
		}
	}
	t.Fatal("lookup exceeded radix depth")
	return componentFence{}
}
