package aixjfs

import (
	"bytes"
	"testing"
)

func TestBuildIndirectAndHardlink(t *testing.T) {
	payload := bytes.Repeat([]byte("abcdefgh"), 6000)
	b, err := Build(4<<20, "/home", 0xa0003, 1, []Node{{Path: "/a", Mode: 0100644, Data: bytes.NewReader(payload)}, {Path: "/b", Mode: 0100644, Hardlink: "/a"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b[page:2*page], b[31*page:32*page]) {
		t.Fatal("secondary superblock mismatch")
	}
	d := b[32*page+16*128:]
	if be.Uint16(d[8:]) != 2 || be.Uint32(d[20:]) != uint32(len(payload)) {
		t.Fatal("wrong inode")
	}
	ptr := int(be.Uint32(d[116:])) * page
	var got []byte
	for i := 0; i < (len(payload)+page-1)/page; i++ {
		a := int(be.Uint32(b[ptr+i*4:])) * page
		got = append(got, b[a:a+page]...)
	}
	if !bytes.Equal(got[:len(payload)], payload) {
		t.Fatal("indirect payload")
	}
}
func TestAllocationMap(t *testing.T) {
	used := make([]bool, 16384+1024)
	for i := 0; i < 42; i++ {
		used[i] = true
	}
	m := allocationMap(used, 1024, 1)
	if be.Uint32(m[4:]) != uint32(len(used)-42) || be.Uint16(m[48:]) != 982 || m[160+84] != 22 || m[160] != 64 {
		t.Fatal("incorrect free counts or tree")
	}
	if !bytes.Equal(m[page:page+2048], m[page+2048:page*2]) || be.Uint32(m[512+12:]) != 1 {
		t.Fatal("map continuation")
	}
}

func TestDoubleIndirectRoundTrip(t *testing.T) {
	payload := make([]byte, (4<<20)+17)
	for i := range payload {
		payload[i] = byte((i/page + i) % 251)
	}
	image, err := Build(8<<20, "/usr", 0xa0003, 1, []Node{{Path: "/library", Mode: 0100644, Data: bytes.NewReader(payload)}})
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := ReadTree(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if len(nodes) != 2 || nodes[1].Path != "/library" {
		t.Fatal("missing library")
	}
	if _, err := nodes[1].Data.ReadAt(got, 0); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("double-indirect payload mismatch", err)
	}
}

func TestRegularFilesAreNotJournaled(t *testing.T) {
	image, err := Build(4<<20, "/", 0xa0003, 1, []Node{{Path: "/init", Mode: 0100755}})
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := ReadTree(bytes.NewReader(image))
	if err != nil || len(nodes) != 2 || nodes[0].Mode&0x10000 == 0 || nodes[1].Mode != 0100755 {
		t.Fatal("incorrect journal mode", err)
	}
}
