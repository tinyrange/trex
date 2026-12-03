package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestRS540ProgramAuxiliaryRelocation(t *testing.T) {
	const source, destination = 0xfe0a87146e000000, 0x30565939fa000000
	raw := make([]byte, 2*pageSize)
	binary.BigEndian.PutUint64(raw, 0x00280010039000a4)
	binary.BigEndian.PutUint64(raw[8:], source)
	binary.BigEndian.PutUint64(raw[pageSize+8:], source)
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x0201, Sections: []Section{
		{Address: source}, {LogicalSize: 2 * pageSize, Data: starfile.NewReader("aux", bytes.NewReader(raw))},
	}}
	r, err := o.RelocateProgramAuxiliary(1, destination)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, r.Size())
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(raw)
	binary.BigEndian.PutUint64(want[8:], destination)
	if !bytes.Equal(got, want) || binary.BigEndian.Uint64(raw[8:]) != source {
		t.Fatal("unexpected changes to auxiliary or source")
	}
	o.Sections[0].Address = destination
	if _, err := o.RelocateProgramAuxiliary(1, destination); err == nil {
		t.Fatal("accepted another program's auxiliary")
	}
}

func TestOnePageProgramAuxiliaryPreservesSavedAddress(t *testing.T) {
	const owner, source, installed = 0x104312000000, 0x123450000000, 0x254331000000
	data := make([]byte, pageSize)
	binary.BigEndian.PutUint64(data, 0x00220008039000b3)
	binary.BigEndian.PutUint64(data[8:], owner)
	binary.BigEndian.PutUint64(data[24:], source+pageSize)
	binary.BigEndian.PutUint64(data[40:], 0x20)
	obj := Object{Release: 0x4100, TargetRelease: 0x3800, Type: 0x0201, Sections: []Section{
		{Address: owner}, {Address: source, LogicalSize: pageSize, Data: starfile.NewReader("aux", bytes.NewReader(data))},
	}}
	r, err := obj.RelocateProgramAuxiliary(1, installed)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, pageSize)
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(data)
	binary.BigEndian.PutUint64(want[8:], installed)
	if !bytes.Equal(got, want) {
		t.Fatal("unexpected changes outside the one-page owner")
	}
	binary.BigEndian.PutUint64(data, 0x00220018039000b3)
	if _, err := obj.RelocateProgramAuxiliary(1, installed); err == nil {
		t.Fatal("accepted larger 0022 header with single-page data")
	}
}

func TestRS540VariableProgramAuxiliary(t *testing.T) {
	const owner, installed = 0x1bb00d000000, 0x3cdf1234000000
	const n = 11 * pageSize
	for _, flags := range []uint32{0x039000a3, 0x03900023} {
		data := make([]byte, n)
		be := binary.BigEndian
		be.PutUint16(data, 0x18)
		be.PutUint16(data[2:], n/512)
		be.PutUint32(data[4:], flags)
		be.PutUint64(data[8:], owner)
		be.PutUint64(data[n-8:], owner)
		o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x0201, Sections: []Section{
			{Address: owner}, {Address: 0x123456000000, LogicalSize: n, Data: starfile.NewReader("0018", bytes.NewReader(data))},
		}}
		r, err := o.RelocateProgramAuxiliary(1, installed)
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Clone(data)
		be.PutUint64(want[8:], installed)
		got := make([]byte, n)
		if _, err := r.ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("variable auxiliary differs (read error %v)", err)
		}
		be.PutUint16(data[2:], n/512-8)
		if _, err := o.RelocateProgramAuxiliary(1, installed); err == nil {
			t.Fatal("accepted mismatched section sector count")
		}
	}
}

func TestProgramPrimaryRelocatesDescriptorPointersAndWrapsHistory(t *testing.T) {
	be := binary.BigEndian
	src := []uint64{0xad0500000000, 0xface00000000, 0xbeef00000000}
	dst := []uint64{0x120100000000, 0x123400000000, 0x567800000000}
	const owner = 0x601100000000
	buf := [][]byte{make([]byte, 3*pageSize), make([]byte, pageSize), make([]byte, 2*pageSize)}
	o := Object{Release: 0x4100, TargetRelease: 0x3800, Type: 0x0201}
	for i, data := range buf {
		be.PutUint16(data, []uint16{1, 0x22, 0x28}[i])
		be.PutUint16(data[2:], uint16(len(data)/512))
		be.PutUint32(data[4:], []uint32{0x03900033, 0x039000b3, 0x039000a4}[i])
		be.PutUint64(data[8:], src[0])
		o.Sections = append(o.Sections, Section{Address: src[i], LogicalSize: uint32(len(data)), Data: starfile.NewReader("program", bytes.NewReader(data))})
	}
	be.PutUint64(buf[1][40:], 32)
	h := buf[0]
	be.PutUint64(h[0x70:], src[0]+pageSize)
	be.PutUint64(h[0x18:], 0x80200000ff000000)
	be.PutUint32(h[0x184:], 15)
	copy(h[0x18b:], []byte{0xc8, 0xc9, 0xe2, 0xe3})
	h[0x188], h[0x189] = 7, 15
	p := h[pageSize:]
	for _, pos := range []int{8, 0x10, 0x18, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x70, 0x78, 0x80, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0} {
		be.PutUint64(p[pos:], src[0]+0x10000+uint64(pos))
	}
	be.PutUint64(p[0x10:], src[0]+0x12b0)
	be.PutUint32(p[0x2b4:], 3)
	for i, addr := range src {
		be.PutUint64(p[0x2c0+i*48:], addr)
	}
	be.PutUint64(p[0x4c0:], src[1])
	be.PutUint64(p[pageSize:], src[2])
	event := time.Date(2026, 12, 1, 5, 38, 43, 0, time.UTC)
	restored, err := o.RestoreProgramPrimary(dst, owner, 23, event)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, restored.Size())
	if _, err := restored.ReadAt(out, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(out[0x68:]) != owner || be.Uint32(out[0x48:]) != 48 || be.Uint16(out[0xa6:]) != 1 ||
		be.Uint64(out[0x80:]) != 23 || out[0x188] != 8 || out[0x189] != 1 || out[0x79] != 2 ||
		!bytes.Equal(out[0x190:0x1a0], []byte{0x0e, 1, 0x26, 0x12, 1, 5, 0x38, 0x43, 5, 0x40, 0, 0, 0, 0, 0, 0}) {
		t.Fatal("primary header or rollover record differs")
	}
	if be.Uint64(out[pageSize+0x28:]) != dst[0]+0x10028 || be.Uint64(out[pageSize+0x320:]) != dst[2] ||
		be.Uint64(out[pageSize+0x4c0:]) != src[1] || !bytes.Equal(out[2*pageSize:], h[2*pageSize:]) {
		t.Fatal("unexpected pointer or opaque program content")
	}
	if _, err := o.RestoreProgramPrimary([]uint64{dst[0], dst[0], dst[2]}, owner, 23, event); err == nil {
		t.Fatal("accepted duplicate destination")
	}
	be.PutUint64(p[0x320:], src[1])
	if _, err := o.RestoreProgramPrimary(dst, owner, 23, event); err == nil {
		t.Fatal("accepted mismatched descriptor")
	}
}

func TestRS540ExpandedLinkage(t *testing.T) {
	const owner, source, installedOwner, installedLink = 0x11000000, 0x22000000, 0x33000000, 0x44000000
	be := binary.BigEndian
	b := make([]byte, 2*pageSize)
	be.PutUint64(b, 0x00220010039000b3)
	be.PutUint64(b[8:], owner)
	be.PutUint64(b[16:], 0x0001030000000000)
	be.PutUint64(b[24:], source+pageSize)
	be.PutUint64(b[64:], owner+8) // reserved control data survives
	be.PutUint64(b[pageSize:], owner+32)
	be.PutUint64(b[pageSize+8:], source+pageSize+4)
	be.PutUint64(b[pageSize+16:], owner+pageSize) // exactly outside owner
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x201, Sections: []Section{{Address: owner, LogicalSize: pageSize}, {Address: source, LogicalSize: 2 * pageSize, Data: starfile.NewReader("linkage", bytes.NewReader(b))}}}
	r, err := o.RestoreProgramAuxiliary(1, []uint64{installedOwner, installedLink})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(b))
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(b)
	for at, v := range map[int]uint64{8: installedOwner, 24: installedLink + pageSize, pageSize: installedOwner + 32, pageSize + 8: installedLink + pageSize + 4} {
		be.PutUint64(want[at:], v)
	}
	if !bytes.Equal(want, got) {
		t.Fatal("incorrect linkage relocation")
	}
	be.PutUint64(b[40:], 0x21)
	if _, err := o.RestoreProgramAuxiliary(1, []uint64{installedOwner, installedLink}); err == nil {
		t.Fatal("accepted an unsupported linkage marker")
	}
}

func TestAssociatedProgramSpace(t *testing.T) {
	const owner, space, data = 0x11000000, 0x22000000, 0x33000000
	const newOwner, newSpace, newData = 0x44000000, 0x55000000, 0x66000000
	be := binary.BigEndian
	h := make([]byte, 2*pageSize)
	be.PutUint64(h, 0x00020010038000b1)
	be.PutUint64(h[8:], 0x77000000) // saved owner can predate this program's save
	be.PutUint64(h[16:], 0x0001000000000000)
	be.PutUint64(h[24:], space+pageSize)
	be.PutUint64(h[32:], data+pageSize+16)
	be.PutUint64(h[40:], 80)
	be.PutUint64(h[pageSize:], data+pageSize+16)
	child := make([]byte, 2*pageSize)
	be.PutUint64(child, 0x00190010038000b1)
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x201, Sections: []Section{
		{Address: owner, LogicalSize: pageSize},
		{Address: space, LogicalSize: 2 * pageSize, Data: starfile.NewReader("ranges", bytes.NewReader(h))},
		{Address: data, LogicalSize: 2 * pageSize, Data: starfile.NewReader("data", bytes.NewReader(child))},
	}}
	dests := []uint64{newOwner, newSpace, newData}
	r, err := o.RestoreProgramAuxiliary(1, dests)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(h))
	if _, err := r.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(h)
	for i, v := range map[int]uint64{8: newOwner, 16: 0x0001030000000000, 24: newSpace + pageSize, 32: newData + pageSize + 16} {
		be.PutUint64(want[i:], v)
	}
	if !bytes.Equal(want, got) {
		t.Fatal("unexpected changes to associated range or space bytes")
	}
	be.PutUint64(h[40:], pageSize)
	if _, err := o.RestoreProgramAuxiliary(1, dests); err == nil {
		t.Fatal("accepted range beyond companion space")
	}
}

func TestRS540InlineSpaceKeepsDataAtByte32(t *testing.T) {
	const owner, space = 0x11000000, 0x22000000
	const newOwner, newSpace = 0x33000000, 0x44000000
	be := binary.BigEndian
	b := make([]byte, pageSize)
	be.PutUint64(b, 0x0002000803880091)
	be.PutUint64(b[8:], owner)
	be.PutUint64(b[16:], 0x0001000000000000)
	be.PutUint64(b[24:], space+32)
	be.PutUint64(b[32:], space+32) // first data word, even if it resembles a pointer
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x0201, Sections: []Section{
		{Address: owner, LogicalSize: pageSize},
		{Address: space, LogicalSize: pageSize, Data: starfile.NewReader("inline", bytes.NewReader(b))},
	}}
	r, err := o.RestoreProgramAuxiliary(1, []uint64{newOwner, newSpace})
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(b)
	be.PutUint32(want[4:], 0x03800091)
	be.PutUint64(want[8:], newOwner)
	be.PutUint64(want[16:], 0x0001030000000000)
	be.PutUint64(want[24:], newSpace+32)
	got := make([]byte, len(b))
	if _, err := r.ReadAt(got, 0); err != nil || !bytes.Equal(want, got) {
		t.Fatalf("inline space mismatch (read error %v)", err)
	}
}
