package ibmisave

import (
	"encoding/binary"
	"testing"
)

func TestSQLMemberDefaultSlots(t *testing.T) {
	be := binary.BigEndian
	const first = 24
	const second = first + 64
	template := make([]byte, second+116)
	be.PutUint32(template, uint32(len(template)))
	be.PutUint16(template[4:], 2)
	be.PutUint32(template[16:], first)
	be.PutUint32(template[20:], second)
	be.PutUint16(template[second+16:], 0x76c)
	template[first+57] = 0xca
	out, err := sqlMemberDefaults(template)
	if err != nil || be.Uint16(out[first:]) != 36 || be.Uint16(out[first+24:]) != 34 || be.Uint16(out[second:]) != 116 || be.Uint16(out[second+24:]) != 82 || out[first+57] != 0xca || template[first+1] != 0 {
		t.Fatal("SQL default logical lengths and retained source", err)
	}
	for _, value := range []uint32{first - 1, first + 32, uint32(len(template)) + 1, 0xffffffff} {
		be.PutUint32(template[20:], value)
		if _, err := sqlMemberDefaults(template); err == nil {
			t.Errorf("accepted invalid second slot %#x", value)
		}
	}
}

func TestBindActiveMemberKey(t *testing.T) {
	const old, base = uint64(1) << 24, uint64(2) << 24
	const savedIndex, index = uint64(3) << 24, uint64(4) << 24
	const first, active, size = 0x800, 0x880, 0x80
	be := binary.BigEndian
	h := make([]byte, pageSize)
	be.PutUint64(h[0x1a0:], base+first)
	be.PutUint64(h[0x1e0:], base+active)
	be.PutUint64(h[first+8:], size)
	be.PutUint64(h[first+0x20:], 0x0000000102000017)
	be.PutUint64(h[active:], old+first)
	be.PutUint64(h[active+8:], size)
	be.PutUint64(h[active+16:], savedIndex)
	be.PutUint64(h[active+0x20:], 0x0000000112001047)
	be.PutUint64(h[active+0x28:], old+active+0x50)
	h[first+0x50] = 0x38
	if err := bindActiveMemberKey(h, old, base, savedIndex, index); err == nil {
		t.Fatal("accepted mismatched saved key method")
	}
	h[active+0x50] = h[first+0x50]
	if err := bindActiveMemberKey(h[:active+size-1], old, base, savedIndex, index); err == nil {
		t.Fatal("accepted a truncated active generation")
	}
	if err := bindActiveMemberKey(h, old, base, savedIndex, index); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(h[active:]) != base+first || be.Uint64(h[active+16:]) != index || be.Uint64(h[active+0x28:]) != base+active+0x50 || h[active+0x50] != 0x38 {
		t.Fatal("active member key bindings")
	}
}
