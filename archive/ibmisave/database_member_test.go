package ibmisave

import (
	"bytes"
	"encoding/binary"
	"io"
	"slices"
	"testing"

	"github.com/tinyrange/trex/storage/star"
)

func TestRestoreMemberData(t *testing.T) {
	const p, s, placed = uint64(1 << 24), uint64(2 << 24), uint64(3 << 24)
	be := binary.BigEndian
	primary, saved := make([]byte, pageSize), make([]byte, 2*pageSize)
	be.PutUint16(primary, 1)
	be.PutUint64(primary[8:], p)
	be.PutUint16(primary[34:], 0x0b90)
	be.PutUint64(primary[0x118:], p+0x4e0)
	be.PutUint64(primary[0x4e0:], s+3*pageSize-1)
	be.PutUint16(saved, 3)
	be.PutUint16(saved[2:], 24)
	be.PutUint32(saved[4:], 0x03b400a4)
	be.PutUint64(saved[8:], p)
	copy(saved[pageSize-1:], "first and second page")
	o := Object{RawName: primary[36:66], Release: 0x4100, TargetRelease: 0x4105, Type: 0x0b90,
		Sections: []Section{{pageSize, p, &star.Bytes{Data: primary}}, {3 * pageSize, s, &star.Bytes{Data: saved}}}}
	r, err := o.RestoreMemberData(placed)
	if err != nil || r.Size() != 3*pageSize {
		t.Fatal("restore sparse record allocation", err)
	}
	got, err := io.ReadAll(io.NewSectionReader(r, 0, r.Size()))
	if err != nil || be.Uint64(got[8:]) != placed || be.Uint64(saved[8:]) != p ||
		!bytes.Equal(got[16:len(saved)], saved[16:]) || !bytes.Equal(got[len(saved):], make([]byte, pageSize)) {
		t.Fatal("incorrect relocated record data", err)
	}
	be.PutUint64(primary[0x4e0:], s+pageSize-1)
	if _, err := o.RestoreMemberData(placed); err == nil {
		t.Fatal("accepted allocation exceeding the member extent")
	}
}

func TestRestoreVariableMemberSections(t *testing.T) {
	const primary, placed = 1 << 24, 7 << 24
	be := binary.BigEndian
	head := make([]byte, pageSize)
	be.PutUint16(head, 1)
	be.PutUint64(head[8:], primary)
	be.PutUint16(head[34:], 0x0b90)
	be.PutUint64(head[0x118:], primary+0x520)
	member := Object{Type: 0x0b90, Release: 0x4100, TargetRelease: 0x4105, RawName: head[36:66],
		Sections: []Section{{pageSize, primary, &star.Bytes{Data: head}}}}
	for i, role := range []uint16{3, 0x13, 0x10} {
		base := uint64(i+2) << 24
		capacity := uint32(2 * pageSize)
		at := 0x520 + 16*i
		last := base + uint64(capacity) - 1
		if role == 0x10 {
			capacity, at, last = pageSize, 0x3c8, base
		}
		be.PutUint64(head[at:], last)
		body := make([]byte, pageSize)
		be.PutUint16(body, role)
		be.PutUint16(body[2:], uint16(capacity/512))
		be.PutUint32(body[4:], 0x03b400a4)
		be.PutUint64(body[8:], primary)
		// A value that resembles an address in the data must survive.
		be.PutUint64(body[32:], primary+64)
		member.Sections = append(member.Sections, Section{capacity, base, &star.Bytes{Data: body}})
	}
	for i := 1; i < len(member.Sections); i++ {
		data, err := member.RestoreMemberSection(i, placed)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.NewSectionReader(data, 0, data.Size()))
		if err != nil || len(got) != int(member.Sections[i].LogicalSize) || be.Uint64(got[8:]) != placed ||
			be.Uint64(got[32:]) != primary+64 || !bytes.Equal(got[pageSize:], make([]byte, len(got)-pageSize)) {
			t.Fatalf("incorrect restored section %d", i)
		}
	}
	be.PutUint64(head[0x530:], member.Sections[2].Address)
	if _, err := member.RestoreMemberSection(2, placed); err == nil {
		t.Fatal("accepted a 0013 binding without the allocation end")
	}
	be.PutUint64(head[0x3c8:], member.Sections[3].Address+pageSize-1)
	if _, err := member.RestoreMemberSection(3, placed); err == nil {
		t.Fatal("accepted a 0010 binding that is not the section base")
	}
}

func TestTwoPageMemberExtentTable(t *testing.T) {
	const primary, data, placed = 1 << 24, 2 << 24, 3 << 24
	be := binary.BigEndian
	head, body := make([]byte, 2*pageSize), make([]byte, pageSize)
	be.PutUint16(head, 1)
	be.PutUint64(head[8:], primary)
	be.PutUint16(head[34:], 0x0b90)
	be.PutUint64(head[0x118:], primary+pageSize+16)
	be.PutUint64(head[pageSize+16:], data+pageSize-1)
	be.PutUint16(body, 3)
	be.PutUint16(body[2:], pageSize/512)
	be.PutUint32(body[4:], 0x03b400a4)
	be.PutUint64(body[8:], primary)
	member := Object{Type: 0x0b90, Release: 0x4100, TargetRelease: 0x4105, RawName: head[36:66],
		Sections: []Section{{2 * pageSize, primary, &star.Bytes{Data: head}}, {pageSize, data, &star.Bytes{Data: body}}}}
	got, err := member.RestoreMemberData(placed)
	if err != nil {
		t.Fatal(err)
	}
	var owner [8]byte
	if _, err := got.ReadAt(owner[:], 8); err != nil || be.Uint64(owner[:]) != placed {
		t.Fatal("incorrect owner in restored member data", err)
	}
	be.PutUint64(head[0x118:], primary+2*pageSize)
	if _, err := member.RestoreMemberData(placed); err == nil {
		t.Fatal("accepted an extent table past the second page")
	}
}

func TestRestoreMemberIndexSpace(t *testing.T) {
	const p, s, m, sharing = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	be := binary.BigEndian
	primary, space := make([]byte, 5*pageSize), make([]byte, 2*pageSize)
	be.PutUint64(primary, 0x0001002803b40034)
	be.PutUint64(primary[8:], p)
	be.PutUint64(primary[24:], s+pageSize)
	be.PutUint16(primary[34:], 0x0c90)
	copy(primary[36:], "FILE      MEMBER    ")
	be.PutUint64(space, 0x0002001003800090)
	be.PutUint64(space[8:], p)
	be.PutUint64(space[16:], 1<<48)
	be.PutUint64(space[24:], s+pageSize)
	be.PutUint64(space[0x1008:], m+0xd00)
	copy(space[0x1020:], "format ID")
	o := Object{RawName: primary[36:66], Release: 0x4100, TargetRelease: 0x4105, Type: 0x0c90,
		Sections: []Section{{5 * pageSize, p, &star.Bytes{Data: primary}}, {2 * pageSize, s, &star.Bytes{Data: space}}}}
	bindings := map[uint64]uint64{p: 5 << 24, s: 6 << 24, m: 7 << 24}
	got, tags, err := o.RestoreMemberIndexSpace(bindings)
	if err != nil || !slices.Equal(tags, []int{0}) || be.Uint64(got[8:]) != bindings[p] || be.Uint64(got[24:]) != bindings[s]+pageSize ||
		be.Uint64(got[0x1008:]) != bindings[m]+0xd00 || !bytes.Equal(got[0x1010:], space[0x1010:]) || be.Uint64(space[8:]) != p {
		t.Fatal("relocate single member link", tags, err)
	}
	be.PutUint64(space[0x1018:], sharing+0x1900)
	if _, _, err := o.RestoreMemberIndexSpace(bindings); err == nil {
		t.Fatal("accepted unbound access-sharing directory")
	}
	bindings[sharing] = bindings[m]
	if _, _, err := o.RestoreMemberIndexSpace(bindings); err == nil {
		t.Fatal("accepted overlapping installed pointers")
	}
	bindings[sharing] = 8 << 24
	got, tags, err = o.RestoreMemberIndexSpace(bindings)
	if err != nil || !slices.Equal(tags, []int{0, 16}) || be.Uint64(got[0x1018:]) != bindings[sharing]+0x1900 {
		t.Fatal("relocate both tagged pointers", tags, err)
	}
	// A populated root can contain arbitrary key bytes, even bytes that
	// resemble a saved address. Only defined pointer slots are relocated.
	const records, owner = 9 << 24, 10 << 24
	be.PutUint64(primary[0x58:], owner)
	be.PutUint32(primary[0x124:], 1)
	be.PutUint64(primary[0x800:], 0xf9f90402)
	be.PutUint64(primary[0x808:], 0xd4c1c3c8c9d5c4e7)
	be.PutUint64(primary[0x820:], 5)
	be.PutUint64(primary[0x8d8:], 1)
	for off, rel := range map[int]uint64{0x70: 0, 0x138: 0x800, 0x140: 0x610, 0x1a0: 0x600, 0x600: 0x60a, 0x640: 0x690, 0x880: 2 * pageSize, 0x8d0: 4 * pageSize, 4 * pageSize: 0x1a} {
		be.PutUint64(primary[off:], p+rel)
	}
	be.PutUint64(primary[0x610:], records)
	be.PutUint64(primary[0x618:], records+0x400)
	be.PutUint64(primary[2*pageSize+32:], p+0x880)
	be.PutUint64(primary[0xd08:], 0xffffffffb302ec4c)
	bindings[records], bindings[owner] = 11<<24, 12<<24
	index, _, _, err := o.RestoreMemberIndex(bindings, 123, true)
	if err != nil || be.Uint64(index[0x4000:]) != bindings[p]+1 || be.Uint64(index[0x618:]) != bindings[records]+0x400 ||
		be.Uint64(index[0x58:]) != bindings[owner] || be.Uint64(index[0x118:]) != 123 || be.Uint64(index[0xd08:]) != 0 ||
		be.Uint64(index[2*pageSize+32:]) != p+0x880 || be.Uint64(primary[4*pageSize:]) != p+0x1a {
		t.Fatal("cold single-segment access path", err)
	}
	// A two-format index has an unaligned second mask pointer. Both
	// formats can refer to the same physical record store.
	multi := bytes.Clone(primary)
	clear(multi[0x600:0x800])
	be.PutUint32(multi[0x124:], 2)
	be.PutUint64(multi[0x140:], p+0x620)
	for off, rel := range map[int]uint64{0x600: 0x614, 0x60a: 0x616, 0x650: 0x720, 0x6d0: 0x780} {
		be.PutUint64(multi[off:], p+rel)
	}
	for _, at := range []int{0x620, 0x6a0} {
		be.PutUint64(multi[at:], records)
		be.PutUint64(multi[at+8:], records+0x400)
		be.PutUint16(multi[at+0x42:], 0x4eb9)
	}
	o.Sections[0].Data = &star.Bytes{Data: multi}
	index, _, _, err = o.RestoreMemberIndex(bindings, 123, true)
	if err != nil || be.Uint64(index[0x60a:]) != bindings[p]+0x616 ||
		be.Uint64(index[0x6a8:]) != bindings[records]+0x400 || be.Uint16(index[0x6e2:]) != 0 {
		t.Fatal("relocate both formats sharing a record store", err)
	}
	be.PutUint32(multi[0x124:], 99)
	if _, _, _, err = o.RestoreMemberIndex(bindings, 123, true); err == nil {
		t.Fatal("accepted a format count extending into the radix root")
	}
	o.Sections[0].Data = &star.Bytes{Data: primary}
	be.PutUint64(primary[4*pageSize+8:], p+pageSize)
	if _, _, _, err := o.RestoreMemberIndex(bindings, 0, true); err == nil {
		t.Fatal("accepted a second segment in the table")
	}
	// The 33-page access paths on B2924_02 carry key data past the
	// small index's table offset. Preserve those bytes during relocation.
	large := make([]byte, 33*pageSize)
	copy(large, primary[:4*pageSize])
	be.PutUint16(large[2:], uint16(len(large)/512))
	be.PutUint64(large[0x820:], 33)
	be.PutUint64(large[0x880:], p+16*pageSize)
	be.PutUint64(large[0x8d0:], p+32*pageSize)
	be.PutUint64(large[4*pageSize:], p+1)
	be.PutUint64(large[32*pageSize:], p+1)
	o.Sections[0] = Section{uint32(len(large)), p, &star.Bytes{Data: large}}
	be.PutUint64(space[0x1008:], m+0xd10)
	index, got, _, err = o.RestoreMemberIndex(bindings, 123, true)
	if err != nil || be.Uint64(index[4*pageSize:]) != p+1 || be.Uint64(index[0x880:]) != bindings[p]+16*pageSize ||
		be.Uint64(index[32*pageSize:]) != bindings[p]+1 || be.Uint64(got[0x1008:]) != bindings[m]+0xd10 {
		t.Fatal("large single-segment access path", err)
	}
	be.PutUint64(large[0x8d0:], p+4*pageSize)
	if _, _, _, err := o.RestoreMemberIndex(bindings, 123, true); err == nil {
		t.Fatal("accepted small table location for large access path")
	}
	o.Sections[0] = Section{5 * pageSize, p, &star.Bytes{Data: primary}}
	if _, _, err := o.RestoreMemberIndexSpace(bindings); err == nil {
		t.Fatal("accepted a file-chain pointer in the access-path space")
	}
}

func TestLinkedMemberKeyChain(t *testing.T) {
	const saved, placed, index, relocated = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	const first, size = 0xff0, 0x60
	be := binary.BigEndian
	primary := make([]byte, 2*pageSize)
	be.PutUint64(primary[0x118:], placed+first-32)
	be.PutUint64(primary[0x1a0:], saved+first+size)
	be.PutUint64(primary[0x1a8:], 2)
	be.PutUint64(primary[0x1c0:], saved+first)
	be.PutUint64(primary[0x1e0:], placed+first+2*size)
	// The second description precedes the first in linked order. Both use
	// the same saved index. The method body contains an address-like literal.
	for _, pos := range []int{first, first + size} {
		entry := primary[pos:]
		be.PutUint64(entry[8:], size)
		be.PutUint64(entry[16:], index)
		be.PutUint64(entry[24:], 5<<24)
		be.PutUint64(entry[40:], saved+uint64(pos)+0x50)
		be.PutUint64(entry[0x50:], saved+first)
	}
	be.PutUint64(primary[first+size:], saved+first)
	bindings := map[uint64]uint64{index: relocated}
	h := bytes.Clone(primary)
	if err := relocateMemberKeyChain(h, saved, placed, bindings); err != nil {
		t.Fatal(err)
	}
	want := map[int]uint64{0x1a0: placed + first + size, 0x1c0: placed + first, first: 0, first + size: placed + first}
	for _, pos := range []int{first, first + size} {
		want[pos+16] = relocated
		want[pos+24] = 0
		want[pos+40] = placed + uint64(pos) + 0x50
		want[pos+0x50] = saved + first
	}
	for at, v := range want {
		if got := be.Uint64(h[at:]); got != v {
			t.Errorf("offset %#x: got %#x, want %#x", at, got, v)
		}
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  uint64
	}{
		{"cycle", first, saved + first + size}, {"unreachable", 0x1a0, saved + first},
		{"foreign link", first + size, index}, {"unbound index", first + 16, 6 << 24},
		{"method outside entry", first + 40, saved + first + size}, {"truncated entry", first + 8, 2 * pageSize},
		{"wrong count", 0x1a8, 1}, {"invalid unique path", 0x1c0, saved + first + 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bytes.Clone(primary)
			be.PutUint64(h[tc.offset:], tc.value)
			if err := relocateMemberKeyChain(h, saved, placed, bindings); err == nil {
				t.Fatal("accepted malformed access-path chain")
			}
		})
	}
}

func TestMemberLevelIndexes(t *testing.T) {
	const base = 7 << 24
	h := make([]byte, pageSize)
	level := make([]byte, 13)
	be := binary.BigEndian
	be.PutUint16(level[11:], 0x3456)
	be.PutUint64(h[0x118:], base+0x700)
	be.PutUint64(h[0x1e0:], base+0x840)
	ids := []uint64{0x123456 << 24, 0x991234 << 24, 0x223456 << 24}
	for i, id := range ids {
		block := h[0x720+96*i:]
		be.PutUint64(block[8:], 96)
		be.PutUint64(block[16:], id)
		be.PutUint32(block[56:], 9*pageSize)
	}
	got, err := memberLevelIndexes(h, base, level)
	if err != nil || len(got) != 2 || got[ids[0]] != 9*pageSize || got[ids[2]] != 9*pageSize {
		t.Fatal("retain both matching segment IDs and their saved allocation sizes", got, err)
	}
	be.PutUint64(h[0x7e8:], 0)
	if _, err := memberLevelIndexes(h, base, level); err == nil {
		t.Fatal("accepted a zero-length key block")
	}
}

// The RS540 QATOCPN member has both saved and omitted indexes. Several
// permanent comparisons name the same saved index and each needs a link.
func TestRebuildSharedMemberComparisons(t *testing.T) {
	be := binary.BigEndian
	const base, stored, omitted = uint64(1 << 24), uint64(2 << 24), uint64(3 << 24)
	const first, size, count = 0x500, 0x60, 4
	const end = first + count*size
	h := make([]byte, pageSize)
	be.PutUint64(h[0x118:], base+first-32)
	be.PutUint64(h[0x1e0:], base+end)
	be.PutUint32(h[0x1b4:], 5)
	for i, flags := range []uint64{0x106002807, 0x280002007, 0x100002007, 0x100002007} {
		block := h[first+i*size:]
		be.PutUint64(block[8:], size)
		index := omitted
		if i == 1 || i == 2 {
			index = stored
		}
		be.PutUint64(block[16:], index)
		be.PutUint64(block[32:], flags)
	}
	if err := rebuildMemberKeys(h, base, map[uint64]bool{stored: true}); err != nil {
		t.Fatal(err)
	}
	if got := be.Uint32(h[0x1b4:]); got != 7 {
		t.Fatalf("generation count %d", got)
	}
	for _, tc := range []struct {
		offset int
		want   uint64
	}{
		{end + 32, 0x106005847}, {first, base + first + 3*size}, {first + size + 32, 0x280000017},
		{first + size + 48, base + first + 2*size}, {first + 2*size + 48, base + first + 3*size},
		{first + 3*size + 48, base + first}, {end + size + 32, 0x290005447},
		{end + size + 48, base + end + 2*size}, {end + 3*size, base + end + 2*size},
	} {
		if got := be.Uint64(h[tc.offset:]); got != tc.want {
			t.Errorf("at %#x got %#x, want %#x", tc.offset, got, tc.want)
		}
	}
}
