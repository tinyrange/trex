package ibmisave

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/tinyrange/trex/storage"

	"github.com/tinyrange/trex/storage/star"
)

func TestDocumentCatalogPath(t *testing.T) {
	const addr = 0x35000000
	be := binary.BigEndian
	catalog := catalogFixture(t, 1)
	r := catalog[catalogPrefixSize:]
	putText(t, r[:30], "SYS0000001")
	be.PutUint16(r[30:], 0x190e)
	putText(t, r[32:62], "QSYS")
	attr := make([]byte, 156)
	be.PutUint32(attr, 1)
	be.PutUint32(attr[4:], 140)
	putText(t, attr[16:36], "DOC")
	putText(t, attr[36:99], "TOP/ENGLISH")
	putText(t, attr[99:143], "Shell document")
	be.PutUint32(r[71:], uint32(len(catalog)))
	be.PutUint32(r[75:], uint32(len(catalog)+len(attr)))
	data := make([]byte, 2*pageSize)
	copy(data[pageSize:], catalog)
	copy(data[pageSize+len(catalog):], attr)
	primary := make([]byte, pageSize)
	be.PutUint64(primary[8:], addr)
	be.PutUint64(primary[24:], addr+0x200)
	be.PutUint16(primary[34:], 0x190e)
	copy(primary[36:66], r[:30])
	putText(t, primary[0xa18:0xa24], "DOC")
	a := Archive{Objects: []Object{
		{Type: 0x19db, Group: 1, Release: 0x4100, Sections: []Section{{Data: &star.Bytes{Data: data}}}},
		{Type: 0x190e, Name: "SYS0000001", RawName: r[:30], Group: 1, Release: 0x4100, Sections: []Section{{Data: &star.Bytes{Data: primary}, Address: addr}}},
	}}
	entries, err := a.DocumentLibraryEntries()
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	d := entries[0]
	if d.Name != "DOC" || d.Parent != "TOP/ENGLISH" || d.Description != "Shell document" || d.Owner != "QSYS" {
		t.Fatalf("wrong namespace binding: %+v", d)
	}
	copy(primary[0xa18:], []byte{0x40, 0x40, 0x40})
	if _, err := a.DocumentLibraryEntries(); err == nil {
		t.Fatal("accepted catalog path inconsistent with saved primary")
	}
}

func TestDIAProfileRefile(t *testing.T) {
	be := binary.BigEndian
	record := func(typ []byte, contents ...[]byte) []byte {
		v := append([]byte{0, 0}, typ...)
		for _, b := range contents {
			v = append(v, b...)
		}
		be.PutUint16(v, uint16(len(v)))
		return v
	}
	id := uint64(0x07d5060c0f291650)
	old := be.AppendUint64(nil, id)
	node := []byte{0xe6, 0xd3, 0xd2, 0xc1, 0xe2, 0xf1, 0xf6}
	identity := record([]byte{0xc7, 0x20, 0x41}, []byte{10, 1}, old, []byte{9, 2}, node)
	opaque := record([]byte{0xc7, 0x09, 1}, old)
	version := record([]byte{0xc7, 0x40, 1}, old)
	header := record([]byte{0xca, 4, 1}, opaque, identity)
	profile := record([]byte{0xca, 3, 1}, header, record([]byte{0xca, 5, 1}, version))
	data := append(bytes.Clone(profile), profile...)
	fresh := uint64(0x07ea0b1e093a2b14)
	if err := refileDIA(data, id, id, fresh, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data[len(profile):], profile) || !bytes.Contains(data[:len(profile)], opaque) || !bytes.Contains(data[:len(profile)], node) ||
		bytes.Count(data[:len(profile)], be.AppendUint64(nil, fresh)) != 2 {
		t.Fatal("DIA provenance, index or document timestamp lost")
	}
	for _, off := range []int{0, 5, 10, 10 + len(opaque), 5 + len(header)} {
		bad := bytes.Clone(profile)
		be.PutUint16(bad[off:], 0xffff)
		if err := refileDIA(bad, id, id, fresh, nil, nil); err == nil {
			t.Fatalf("accepted invalid extent at %x", off)
		}
	}
}

func TestFolderSelectsRestoredLanguage(t *testing.T) {
	const parent = uint64(5) << 24
	const child = uint64(7) << 24
	const calendar = 0x07d5060508053063
	be := binary.BigEndian
	buf := make([]byte, 2*pageSize)
	be.PutUint16(buf[0x420:], 256)
	be.PutUint32(buf[0x424:], 0xc00)
	be.PutUint32(buf[0x428:], 512)
	be.PutUint32(buf[0x42c:], 2)
	be.PutUint64(buf[0x480:], calendar)
	putText(t, buf[0xe10:0xe1c], "LANG1")
	putText(t, buf[0xf10:0xf1c], "LANG2")
	buf[0xe4c], buf[0xf4c] = 0xc6, 0xc6
	f := make([]byte, pageSize)
	be.PutUint64(f[8:], child)
	be.PutUint16(f[2:], 8)
	be.PutUint16(f[34:], 0x1912)
	be.PutUint64(f[0x3f8:], child+0x1900)
	be.PutUint64(f[0xa08:], parent+0x19ff)
	be.PutUint64(f[0xa10:], calendar)
	be.PutUint32(f[0x208:], 0xe00)
	be.PutUint32(f[0x400:], 0xc6c80400)
	putText(t, f[0xa18:0xa24], "LANG2")
	f[0x4b0] = 0x80
	files := []storage.Reader{&star.Bytes{Data: f}}
	bad := bytes.Clone(buf)
	be.PutUint32(bad[0x42c:], ^uint32(0))
	if _, err := rebuildFolderRows(bad, files, parent); err == nil {
		t.Fatal("accepted out-of-bounds directory")
	}
	bad = bytes.Clone(buf)
	be.PutUint32(bad[0x428:], 256)
	if _, err := rebuildFolderRows(bad, files, parent); err == nil {
		t.Fatal("accepted active rows beyond declared directory capacity")
	}
	tags, err := rebuildFolderRows(buf, files, parent)
	if err != nil || !slices.Equal(tags, []int{0xe00}) ||
		be.Uint32(buf[0x42c:]) != 1 || be.Uint32(buf[0x4a8:]) != 3 ||
		be.Uint64(buf[0xe08:]) != child+0x1900 || !bytes.Equal(buf[0xe10:0xe1c], f[0xa18:0xa24]) ||
		be.Uint32(buf[0xe48:]) != 0xe00 || buf[0xe50] != 0x80 {
		t.Fatalf("wrong filed language entry or tags: %v, %v", tags, err)
	}
	be.PutUint64(f[0xa10:], 1)
	if _, err := rebuildFolderRows(buf, files, parent); err == nil {
		t.Fatal("accepted child of another parent identity")
	}
}

func TestDocumentRootDirectory(t *testing.T) {
	const folder, root, library, owner = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	template := make([]byte, pageSize)
	be := binary.BigEndian
	be.PutUint64(template[24:], folder+0x200)
	be.PutUint16(template[34:], 0x1912)
	be.PutUint32(template[0x200:], 0xc3c80200)
	be.PutUint32(template[0x400:], 0xc6c80400)
	be.PutUint16(template[0x420:], 256)
	e := DocumentLibraryEntry{Object: Object{Type: 0x1912, Release: 0x4100, Sections: []Section{{Address: folder, Data: &star.Bytes{Data: template}}}}}
	makeChild := func(addr uint64, name string) storage.Reader {
		h := make([]byte, pageSize)
		be.PutUint64(h[8:], addr)
		be.PutUint16(h[2:], 8)
		be.PutUint16(h[34:], 0x1912)
		be.PutUint32(h[0x200:], 0xc3c80200)
		be.PutUint32(h[0x208:], pageSize-512)
		be.PutUint64(h[0x3f8:], addr+0x1900)
		be.PutUint32(h[0x400:], 0xc6c80400)
		be.PutUint64(h[0xa08:], root+0x19ff)
		be.PutUint64(h[0xa10:], documentRootCalendar)
		putText(t, h[0xa18:0xa24], name)
		return &star.Bytes{Data: h}
	}
	kids := []storage.Reader{makeChild(7<<24, "Z"), makeChild(8<<24, "A")}
	r, tags, err := e.DocumentRoot(root, library, owner, 11, 12, 13, "TEST", kids)
	if err != nil || !slices.Equal(tags, []int{0x3f0, 0xc00, 0xd00}) {
		t.Fatal(tags, err)
	}
	h := make([]byte, pageSize)
	if _, err := star.ReadFullAt(r, h, 0); err != nil {
		t.Fatal(err)
	}
	if r.Size() != 17*pageSize || be.Uint64(h[0x58:]) != owner || be.Uint32(h[0x4a8:]) != 4 ||
		be.Uint64(h[0xc08:]) != 8<<24|0x1900 || be.Uint64(h[0xd08:]) != 7<<24|0x1900 || be.Uint32(h[0xc48:]) != pageSize-512 {
		t.Fatal("incorrect root allocation, slot order, or child space length")
	}
}

func TestNewFilingProfileReindexesProperties(t *testing.T) {
	be := binary.BigEndian
	record := func(key []byte, contents ...[]byte) []byte {
		payload := bytes.Join(contents, nil)
		return append(append(be.AppendUint16(nil, uint16(2+len(key)+len(payload))), key...), payload...)
	}
	const oldID, newID = 0x07d5060c0f291650, 0x07ea0b1e093b291e
	initial := be.AppendUint64(nil, oldID)
	identity := record([]byte{0xc7, 0x20, 0x41}, []byte{10, 1}, initial, []byte{3, 2, 0xe6})
	format := record([]byte{0xc7, 1, 1}, []byte{1, 2})
	created := record([]byte{0xc7, 7, 1}, initial[:6])
	modified := record([]byte{0xc7, 8, 1}, initial[:6])
	description := record([]byte{0xc7, 0, 0x41}, []byte{6, 1, 2, 0xb9, 1, 0xf4, 3, 2, 0xe7})
	change := record([]byte{0xc7, 0x40, 1}, initial)
	source := record([]byte{0xca, 3, 1}, record([]byte{0xca, 4, 1}, format, identity, modified, created, description),
		record([]byte{0xca, 5, 1}, change))
	pristine := bytes.Clone(source)
	for _, folder := range []bool{false, true} {
		b, err := newFilingProfile(source, newID, []byte{0xe2, 0xe3}, []byte{0xe8, 0xe9}, folder)
		if err != nil {
			t.Fatal(err)
		}
		n := int(be.Uint16(b))
		index := b[n:]
		if count := int(be.Uint16(index)); count != 6 || len(index) != 2+8*count {
			t.Fatal("incorrect property directory")
		}
		var keys []uint16
		for at := 2; at < len(index); at += 8 {
			offset := int(be.Uint16(index[at+6:]))
			key := be.Uint16(index[at+4:])
			keys = append(keys, key)
			if offset+5 > n || !bytes.Equal(index[at+3:at+6], b[offset+2:offset+5]) {
				t.Fatal("stale property offset", key)
			}
			switch key {
			case 0x2041:
				if int(be.Uint16(b[offset:])) != 19 || be.Uint64(b[offset+7:]) != newID {
					t.Fatal("filing identity")
				}
			case 0x0041:
				if folder && !bytes.Equal(b[offset+11:offset+15], []byte{4, 2, 0xe8, 0xe9}) {
					t.Fatal("folder name")
				}
			case 0x0701:
				date := initial
				if folder {
					date = be.AppendUint64(nil, newID)
				}
				if !bytes.Equal(b[offset+5:offset+11], date[:6]) {
					t.Fatal("creation date")
				}
			}
		}
		if !folder && keys[1] != 0x0041 {
			t.Fatal("copied shell property order")
		}
	}
	if !bytes.Equal(pristine, source) {
		t.Fatal("mutated source DIA properties")
	}
	if _, err := newFilingProfile(source[:len(source)-1], newID, []byte{1}, nil, false); err == nil {
		t.Fatal("accepted truncated source")
	}
}
