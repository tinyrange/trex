package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestReceiverStreamEnd(t *testing.T) {
	be := binary.BigEndian
	data := make([]byte, 0x90)
	for i, n := range []uint64{2, 7, 12} {
		at := 0x40 + 16*i
		be.PutUint32(data[at+4:], 16)
		be.PutUint64(data[at+8:], n)
		be.PutUint32(data[at+16:], 16)
	}
	for _, tc := range []struct {
		last  uint64
		end   int
		found bool
	}{{1, 0x40, false}, {2, 0x50, true}, {6, 0x50, false}, {7, 0x60, true}, {12, 0x70, true}} {
		end, found, err := receiverStreamEnd(data, 2, 1, tc.last)
		if err != nil || end != tc.end || found != tc.found {
			t.Fatalf("through %d: got %#x, %v, %v", tc.last, end, found, err)
		}
	}
	for _, at := range []int{0x44, 0x4f, 0x50, 0x64, 0x70} {
		data[at] ^= 0xff
		if _, _, err := receiverStreamEnd(data, 2, 1, 7); err == nil {
			t.Errorf("accepted bad journal entry at %#x", at)
		}
		data[at] ^= 0xff
	}
}

func TestActiveReceiverAttachmentSequence(t *testing.T) {
	be := binary.BigEndian
	o := objectFixture(t, 0x701)
	o.Release, o.TargetRelease = 0x4100, 0x4105
	o.Sections = append(o.Sections, make([]Section, 8)...)
	data := make([]byte, 5*pageSize)
	o.Sections[8] = Section{Address: 2 << 24, LogicalSize: uint32(len(data)), Data: &starfile.Bytes{Data: data}}
	be.PutUint16(data, 2)
	be.PutUint64(data[8:], o.Sections[0].Address)
	be.PutUint64(data[24:], o.Sections[8].Address+4*pageSize)
	body := data[4*pageSize:]
	be.PutUint32(body[0x20:], 0xe0)
	putText(t, body[0x32:0x3c], "LIB")
	dir := body[0xe0:]
	be.PutUint32(dir, 4)
	be.PutUint32(dir[4:], 4)
	be.PutUint32(dir[8:], 0x100)
	be.PutUint32(dir[12:], 0x1c0)
	for i, s := range []struct{ name, member, kind string }{{"TEST", "", "JRNRCV"}, {"ONE", "", "FILE"}, {"ONE", "MEMBER", "QDDS"}, {"TWO", "", "FILE"}} {
		r := dir[0x100+64*i:][:64]
		be.PutUint64(r, 0xebc0001234567890)
		be.PutUint16(r[8:], uint16(i))
		putText(t, r[10:20], s.name)
		putText(t, r[20:30], "LIB")
		putText(t, r[30:40], s.member)
		putText(t, r[40:47], s.kind)
	}
	p := activeReceiverPlacement{Receiver: 3 << 24, Space: 4 << 24, Journal: 5 << 24, Index: 6 << 24, IndexSpace: 7 << 24, Library: 8 << 24, IndexOwner: 9 << 24, Identity: 0x100, System: "SYS"}
	input := []receiverAttachment{{"TWO", 14}, {"ONE", 5}}
	built, err := o.startReceiverSubjects(p, input)
	if err != nil {
		t.Fatal(err)
	}
	if input[0].File != "TWO" || be.Uint32(dir) != 4 {
		t.Fatal("mutated input")
	}
	space := built.Space.data[4*pageSize:]
	if be.Uint32(space[0xe0:]) != 5 {
		t.Fatal("missing receiver subjects")
	}
	for i, want := range []uint64{0, 2, 5, 6, 14} {
		if got := be.Uint64(space[0x1e0+64*i+48:]); got != want {
			t.Fatalf("subject %d sequence %d, want %d", i, got, want)
		}
	}
	for _, bad := range [][]receiverAttachment{
		{{"ONE", 4}}, {{"ONE", 5}, {"TWO", 6}}, {{"ONE", 5}, {"ONE", 9}}, {{"ONE", ^uint64(0)}}, {{"ABSENT", 5}},
	} {
		if _, err := o.startReceiverSubjects(p, bad); err == nil {
			t.Errorf("accepted invalid attachment %v", bad)
		}
	}
}

func TestRegisterAttachedFileAndStorage(t *testing.T) {
	be := binary.BigEndian
	j := make([]byte, pageSize)
	r := make([]byte, 3*pageSize)
	space := make([]byte, 5*pageSize)
	initial := make([]byte, 2*pageSize)
	journal := uint64(0x0249ade278000000)
	stream := uint64(0x172aefa285000000)
	be.PutUint64(j[8:], journal)
	be.PutUint64(r[0x400:], stream+0x3e4)
	be.PutUint32(initial[0x3e4:], 132)
	be.PutUint32(space[0x40e0:], 4)
	for i, kind := range []string{"FILE", "QDDS"} {
		s := space[0x4260+i*64:]
		be.PutUint64(s, 0x0020000000000000|journal>>24)
		be.PutUint16(s[8:], uint16(i+1))
		raw, _ := documentName(kind, 7)
		copy(s[40:], raw)
		be.PutUint64(s[48:], uint64(5+i))
		be.PutUint64(s[56:], uint64(5+i))
	}
	objects := []uint64{0x33c5c7aedf000000, 0x11fd5af80b000000}
	got, err := appendJournalAttachments(j, r, space, initial, objects)
	if err != nil {
		t.Fatal(err)
	}
	for i, typ := range []uint32{0x19001085, 0x0b001085} {
		rec := got[0x3e4+i*240:]
		slot := j[0x3c0+i*64:]
		if be.Uint64(rec[8:]) != uint64(5+i) || be.Uint32(rec[16:]) != typ || be.Uint32(rec[93+72:]) != uint32(0x180+i*64) ||
			be.Uint64(slot) != objects[i] || !bytes.Equal(slot[32:42], rec[79:89]) || !bytes.Equal(slot[32:42], rec[93+76:93+86]) {
			t.Fatalf("bad subject or entry %d", i)
		}
	}
	if be.Uint64(r[0x400:]) != stream+0x3e4+480 || be.Uint64(r[0x258:]) != 6 || be.Uint32(j[0x220:]) != 4 ||
		be.Uint32(got[0x3e4+480:]) != 240 {
		t.Fatal("bad receiver cursor or sequence")
	}
	be.PutUint64(space[0x4260+48:], 149)
	if _, err := appendJournalAttachments(j, r, space, initial, objects); err == nil {
		t.Fatal("accepted a gap in registration sequences")
	}
}
