package yaffs2

import (
	"bytes"
	"io"
	"testing"

	"github.com/tinyrange/trex/filesystem/unixfs"
)

func factoryPage(id, chunk, count uint32) []byte {
	p := make([]byte, pageSize)
	for i, v := range []uint32{factorySeq, id, chunk, count} {
		le.PutUint32(p[dataSize+4*i:], v)
	}
	return p
}

func header(id, kind, mode uint32, name string) []byte {
	p := factoryPage(id, 0, 0xffff)
	le.PutUint32(p, kind)
	le.PutUint32(p[4:], 1)
	copy(p[10:], name)
	le.PutUint32(p[268:], mode)
	return p
}

func TestFactoryPreservesFilesAndLinks(t *testing.T) {
	root := header(1, 3, unixfs.Directory|0755, "")
	file := header(257, 1, unixfs.Regular|0750, "tool")
	le.PutUint32(file[272:], 2000)
	le.PutUint32(file[292:], dataSize+2)
	first, last := factoryPage(257, 1, dataSize), factoryPage(257, 2, 2)
	copy(first[dataSize-2:], "ab")
	copy(last, "cd")
	link := header(258, 2, unixfs.Symlink|0777, "symlink")
	copy(link[300:], "tool")
	hard := header(259, 4, 0xffffffff, "hardlink")
	le.PutUint32(hard[296:], 257)
	img := bytes.Join([][]byte{root, file, first, last, link, hard}, nil)
	entries, err := ReadFactory(bytes.NewReader(img), 4)
	if err != nil {
		t.Fatal(err)
	}
	e := map[string]unixfs.Entry{}
	for _, entry := range entries {
		e[entry.Path] = entry
	}
	var buf [5]byte
	n, err := e["tool"].Data.ReadAt(buf[:], dataSize-2)
	if n != 4 || string(buf[:n]) != "abcd" || err != io.EOF {
		t.Fatalf("cross-page read %d %q %v", n, buf, err)
	}
	if e["symlink"].Target != "tool" || !e["hardlink"].Hardlink || e["hardlink"].UID != 2000 || e["hardlink"].Target != "tool" {
		t.Fatal("incorrect link metadata")
	}
}

func TestRejectDamagedFactory(t *testing.T) {
	root := header(1, 3, unixfs.Directory|0755, "")
	file := header(4, 1, unixfs.Regular|0644, "bin")
	le.PutUint32(file[292:], 2)
	invalid := map[string][][]byte{
		"absent data":      {root, file},
		"wrong object":     {root, file, factoryPage(5, 1, 2)},
		"wrong chunk":      {root, file, factoryPage(4, 2, 2)},
		"wrong length":     {root, file, factoryPage(4, 1, 1)},
		"parent traversal": {root, header(2, 3, unixfs.Directory|0755, "..")},
		"duplicate object": {root, root},
		"truncated page":   {root[:pageSize-1]},
	}
	for name, pages := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadFactory(bytes.NewReader(bytes.Join(pages, nil)), 10); err == nil {
				t.Fatal("accepted malformed image")
			}
		})
	}
}
