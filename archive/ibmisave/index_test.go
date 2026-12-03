package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestRestoreIndexValidatesBindingsAndBorrowsBody(t *testing.T) {
	const p, a, dest, aux, context, profile = 1 << 24, 2 << 24, 3 << 24, 4 << 24, 5 << 24, 6 << 24
	be := binary.BigEndian
	main, space := make([]byte, 5*pageSize), make([]byte, 2*pageSize)
	be.PutUint64(main, 0x00010028039000b2)
	be.PutUint64(space, 0x0002001003800092)
	for _, h := range [][]byte{main, space} {
		be.PutUint64(h[8:], p)
		be.PutUint64(h[24:], a+pageSize)
	}
	be.PutUint16(main[34:], 0x0e08)
	be.PutUint64(main[0x58:], p)
	be.PutUint64(main[0x70:], p)
	be.PutUint64(main[0x120:], p+0x400)
	be.PutUint64(main[0x400:], 0xeaea0401)
	be.PutUint64(main[0x408:], 0xd4c1c3c8c9d5c4e7)
	be.PutUint64(main[0x480:], p+pageSize)
	be.PutUint64(main[0x4a8:], p+uint64(len(main)))
	be.PutUint64(main[0x4b8:], p+2*pageSize)
	be.PutUint64(main[0x6c0:], p)
	be.PutUint64(main[2*pageSize:], p+16)
	be.PutUint64(space[pageSize:], a+pageSize)
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x0e08, Sections: []Section{
		{Address: p, LogicalSize: uint32(len(main)), Data: starfile.NewReader("primary", bytes.NewReader(main))},
		{Address: a, LogicalSize: uint32(len(space)), Data: starfile.NewReader("space", bytes.NewReader(space))},
	}}
	mp, ap, err := o.RestoreIndex(dest, aux, context, profile, 123)
	if err != nil {
		t.Fatal(err)
	}
	m, s := make([]byte, mp.Size()), make([]byte, ap.Size())
	if _, err := mp.ReadAt(m, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ap.ReadAt(s, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(m[0x4a8:]) != dest+uint64(len(main)) || be.Uint64(m[0x4b8:]) != dest+2*pageSize || be.Uint64(m[0x58:]) != profile || be.Uint64(m[0x80:]) != 123 || be.Uint64(s[8:]) != dest || be.Uint64(s[24:]) != aux+pageSize ||
		!bytes.Equal(main[0x6c8:], m[0x6c8:]) || !bytes.Equal(space[32:], s[32:]) {
		t.Fatal("incorrect index controls or data")
	}
	be.PutUint64(main[0x4b8:], p+uint64(len(main)))
	if _, _, err := o.RestoreIndex(dest, aux, context, profile, 123); err == nil {
		t.Fatal("accepted free-list head beyond the end of the index")
	}
}
