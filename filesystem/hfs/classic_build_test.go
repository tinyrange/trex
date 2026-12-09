package hfs

import (
	"bytes"
	"fmt"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestClassicHFSBuild(t *testing.T) {
	boot := append([]byte("LK"), make([]byte, 1022)...)
	data, resource := []byte("system data"), bytes.Repeat([]byte{0xe5}, 1100)
	rows := []Entry{
		{Path: "/System Folder", Name: []byte("System Folder"), Kind: "directory"},
		{Path: "/System Folder/System", Name: []byte("System"), Kind: "file",
			FinderInfo: append([]byte("zsysMACS"), make([]byte, 24)...),
			Data:       &starfile.Bytes{Data: data}, Resource: &starfile.Bytes{Data: resource}},
	}
	for i := range 30 {
		name := fmt.Sprintf("Document %02d", i)
		rows = append(rows, Entry{Path: "/" + name, Name: []byte(name), Kind: "file"})
	}
	const size = 32 << 20
	r, err := BuildClassic(rows, ClassicBuildOptions{Size: size, Name: []byte("System 7.0"),
		BootBlocks: &starfile.Bytes{Data: boot}, BlessedPath: "/System Folder"})
	if err != nil {
		t.Fatal(err)
	}
	read := func(source starfile.File, at int64, size int) []byte {
		t.Helper()
		got := make([]byte, size)
		if _, err := starfile.ReadFullAt(source, got, at); err != nil {
			t.Fatal(err)
		}
		return got
	}
	f := starfile.NewReader("volume", r)
	got, err := Open(f, len(rows)+1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Name, []byte("System 7.0")) || len(got.Entries) != len(rows)+1 {
		t.Fatalf("unexpected catalog: %q, %d records", got.Name, len(got.Entries))
	}
	mdb := read(f, 1024, 512)
	if !bytes.Equal(read(f, size-1024, 512), mdb) || !bytes.Equal(read(f, 0, 1024), boot) {
		t.Fatal("alternate MDB or boot blocks differ")
	}
	for _, e := range got.Entries {
		switch e.Path {
		case "/System Folder":
			if e.ID == 0 || be.Uint32(mdb[92:]) != e.ID {
				t.Fatal("System Folder is not blessed")
			}
		case "/System Folder/System":
			if !bytes.Equal(read(e.Data, 0, len(data)), data) ||
				!bytes.Equal(read(e.Resource, 0, len(resource)), resource) ||
				string(e.FinderInfo[:8]) != "zsysMACS" {
				t.Fatal("System file forks or Finder info differ")
			}
		}
	}
	base := int64(be.Uint16(mdb[28:])) * 512
	block := int64(be.Uint32(mdb[20:]))
	tree := base + int64(be.Uint16(mdb[150:]))*block
	header := read(f, tree, 512)
	root := read(f, tree+int64(be.Uint32(header[16:]))*512, 512)
	// Independently follow the first classic fixed-size index key. A
	// sequential leaf scan would pass even with a broken root index.
	if be.Uint16(header[14:]) < 2 || root[8] != 0 || root[14] != 37 {
		t.Fatal("expected a classic fixed-key catalog index")
	}
	first := read(f, tree+int64(be.Uint32(root[52:]))*512, 512)
	if first[8] != 0xff || !bytes.Equal(first[16:24], root[16:24]) {
		t.Fatal("index key does not lead to first leaf")
	}
}

func TestClassicHFSRejectsEquivalentNames(t *testing.T) {
	options := ClassicBuildOptions{Size: 4 << 20, Name: []byte("Disk")}
	rows := []Entry{
		{Path: "/Finder", Kind: "file", Name: []byte("Finder")},
		{Path: "/finder", Kind: "file", Name: []byte("finder")},
	}
	if _, err := BuildClassic(rows, options); err == nil {
		t.Fatal("accepted duplicate under Macintosh collation")
	}
}
