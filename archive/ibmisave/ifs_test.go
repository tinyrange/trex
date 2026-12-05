package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/tinyrange/trex/storage/star"
)

func TestRS540IFSStream(t *testing.T) {
	const base = 0x03000000
	catalog := make([]byte, 4096)
	b := catalog[256:]
	be := binary.BigEndian
	be.PutUint64(catalog[24:], base+256)
	copy(b[42:], []byte{0xc8, 0xc4, 0xd9, 0, 7})
	pointer := func(at, value int) { be.PutUint32(b[at+1:], uint32(value)) }
	name := func(at int, value string) {
		text := utf16.Encode([]rune(value))
		be.PutUint32(b[at:], uint32(len(text)*2))
		for i, ch := range text {
			be.PutUint16(b[at+4+i*2:], ch)
		}
	}
	pointer(47, 100)
	copy(b[100:], []byte{0xc4, 0xc9, 0xd9, 0, 4})
	pointer(110, 200)
	pointer(115, 150)
	be.PutUint32(b[125:], 1)
	name(150, "/Docs")
	copy(b[200:], []byte{0xd3, 0xd5, 0xd2, 0, 9})
	pointer(210, 300)
	pointer(230, 500)
	pointer(215, 650)
	pointer(220, 800)
	be.PutUint32(b[650:], 1)
	putText(t, b[650+0x38:650+0x42], "MYGROUP")
	be.PutUint32(b[800:], 3)
	be.PutUint16(b[563:], 1200)
	be.PutUint32(b[516:], 0x81a0)
	putText(t, b[520:530], "MYOWNER")
	be.PutUint32(b[800+0x40:], 0x81a0)
	be.PutUint32(b[800+0x64:], 1)
	be.PutUint64(b[800+0x58:], 3)
	be.PutUint32(b[800+0x30:], 10)
	be.PutUint32(b[800+0x34:], 123456)
	be.PutUint16(b[538:], 0x1e01)
	pointer(240, 400)
	name(305, "日本語")
	id := bytes.Repeat([]byte{0x12}, 30)
	be.PutUint32(b[400:], 1)
	be.PutUint16(b[404:], 0x1e01)
	copy(b[406:], id)
	s := make([]byte, 8192)
	be.PutUint64(s, 0x0001001003908000)
	be.PutUint64(s[8:], 0x67000000)
	be.PutUint64(s[0x18:], 0xff000000)
	be.PutUint32(s[0x20:], 0x80001e01)
	be.PutUint64(s[0x70:], 0x67000000)
	be.PutUint64(s[0x400:], 0x67000000)
	be.PutUint32(s[0x2e0:], 0x40)
	be.PutUint64(s[0x298:], 3)
	copy(s[4096:], "abc")
	a := Archive{Objects: []Object{
		{Group: 1, Type: 0x19db, Release: 0x4100, Sections: []Section{{Address: base, Data: &star.Bytes{Data: catalog}}}},
		{Group: 1, Type: 0x1e01, RawName: id, Sections: []Section{{Data: &star.Bytes{Data: s}}}},
	}}
	rows, err := a.IFSEntries()
	if err != nil || len(rows) != 2 || rows[0].Path != "/Docs" || rows[0].Data != nil || rows[1].Path != "/Docs/日本語" {
		t.Fatal(rows, err)
	}
	data, err := star.ReadAll(rows[1].Data)
	if err != nil || string(data) != "abc" {
		t.Fatal(data, err)
	}
	placement := IFSLinkPlacement{Stream: 0x34000000, Slot: 0x45000da0, Filesystem: 0x123400000065, FileNumber: 20, Restored: 32, Created: 16}
	link, err := rows[1].RestoreLink(placement)
	if err != nil || len(link) != 0x130 {
		t.Fatal(link, err)
	}
	if be.Uint64(link) != placement.Stream || be.Uint64(link[0x118:]) != placement.Slot || be.Uint64(link[0xe4:]) != placement.Filesystem ||
		be.Uint32(link[0xe0:]) != 20 || be.Uint32(link[0x9c:]) != 0x81a0 || textIdentifier(link[0xa0:0xaa]) != "MYGROUP" ||
		textIdentifier(link[0x104:0x10e]) != "MYOWNER" || be.Uint64(link[0x70:]) != 0x4a2fec4c82000000+10123456*4096 {
		t.Fatalf("stream link lost saved attributes or destination binding: %x", link)
	}
	bindings := IFSStreamBindings{Owner: 0x56000000, VNodeGeneration: 0x2000000000, VNode: 0xff003000, Message: 0x45000800, RestoreStarted: 128}
	stream, err := rows[1].RestoreStream(link, bindings)
	if err != nil {
		t.Fatal(err)
	}
	object := make([]byte, stream.Size())
	if _, err = stream.ReadAt(object, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(object[0xe8:]) != placement.Slot || be.Uint64(object[0x400:]) != placement.Stream || be.Uint64(object[0x330:]) != bindings.Message ||
		!bytes.Equal(object[4096:], s[4096:]) {
		t.Fatal("installed stream binding or payload")
	}
	bindings.VNode, bindings.Message = 0, 0
	cold, err := rows[1].RestoreStream(link, bindings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cold.ReadAt(object, 0); err != nil || object[0xd3] != 0x20 || be.Uint64(object[0xd8:]) != 0 || be.Uint64(object[0x330:]) != 0 {
		t.Fatal("cold stream lost its lookup flag or retained a saved binding", err)
	}
	bindings.VNodeGeneration = 0
	if _, err := rows[1].RestoreStream(link, bindings); err == nil {
		t.Fatal("unresolvable stream accepted")
	}
	bindings.VNodeGeneration = 0x20 << 32
	link[0x104] ^= 0xff
	if _, err := rows[1].RestoreStream(link, bindings); err == nil {
		t.Fatal("foreign directory entry accepted")
	}
	link[0x104] ^= 0xff
	if _, err := rows[0].RestoreLink(placement); err == nil {
		t.Fatal("directory accepted as a stream")
	}
	be.PutUint32(b[800+0x34:], 1000000)
	bad, err := a.IFSEntries()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad[1].RestoreLink(placement); err == nil {
		t.Fatal("invalid fractional timestamp")
	}
	be.PutUint32(b[800+0x34:], 123456)
	for _, corrupt := range []func(){
		func() { pointer(105, 100) }, func() { pointer(210, 100000) }, func() { b[240] = 1 },
		func() { b[406]++ }, func() { be.PutUint32(b[305:], 0xffffffff) }, func() { be.PutUint16(b[309:], 0xd800) },
		func() { be.PutUint64(s[0x298:], 4097) }, func() { be.PutUint32(b[125:], 2) },
	} {
		original := bytes.Clone(b)
		corrupt()
		if _, err := a.IFSEntries(); err == nil {
			t.Error("accepted corrupt IFS catalog or stream")
		}
		copy(b, original)
		be.PutUint64(s[0x298:], 3)
	}

	// Option 33 saves place the catalog at 0x1000 and attach a separate
	// auxiliary space. Either way, the stream is a view of the primary.
	paged := make([]byte, 8192)
	copy(paged[4096:], b)
	be.PutUint64(paged[24:], base+4096)
	be.PutUint32(paged[4096+800:], 4)
	be.PutUint32(paged[4096+800+0x8c:], 1208)
	be.PutUint16(paged[4096+563:], 0)
	a.Objects[0].Sections[0].Data = &star.Bytes{Data: paged}
	const primary = 0x67000000
	aux := make([]byte, 8192)
	be.PutUint16(aux, 0x28)
	be.PutUint32(aux[4:], 0x039000a4)
	be.PutUint64(aux[8:], primary)
	a.Objects[1].Sections[0].Address = primary
	a.Objects[1].Sections = append(a.Objects[1].Sections, Section{Data: &star.Bytes{Data: aux}})
	rows, err = a.IFSEntries()
	if err != nil || len(rows) != 2 || rows[1].Path != "/Docs/日本語" {
		t.Fatal(rows, err)
	}
	data, err = star.ReadAll(rows[1].Data)
	if err != nil || string(data) != "abc" {
		t.Fatal(data, err)
	}
	link, err = rows[1].RestoreLink(placement)
	if err != nil || be.Uint32(link[0xcc:]) != 1208 {
		t.Fatal("lost the CCSID from the version 4 stream stat", err)
	}
	be.PutUint64(aux[8:], primary+0x1000000)
	if _, err := a.IFSEntries(); err == nil {
		t.Fatal("accepted an auxiliary space owned by a different stream")
	}
}
