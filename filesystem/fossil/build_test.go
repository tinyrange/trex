package fossil

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

func TestBuildLocalDirectoryAndIndirectFile(t *testing.T) {
	payload := bytes.Repeat([]byte("Plan 9\n"), 1600)
	entries := []Entry{
		{Path: "/active/file", Owner: "glenda", Group: "glenda", Mode: 0664, Data: bytes.NewReader(payload)},
		{Path: "/", Owner: "adm", Group: "adm", Mode: Directory | 0555},
		{Path: "/active", Owner: "adm", Group: "adm", Mode: Directory | 0555},
	}
	const size = 4 << 20
	f, err := Build(context.Background(), entries, size, "fsys main config *\n")
	if err != nil {
		t.Fatal(err)
	}
	read := func(offset int64, size int) []byte {
		t.Helper()
		b := make([]byte, size)
		if _, err := f.ReadAt(b, offset); err != nil {
			t.Fatal(err)
		}
		return b
	}
	order := binary.BigEndian
	header := read(headerOffset, 24)
	if order.Uint32(header) != 0x3776ae89 || order.Uint16(header[6:]) != blockSize {
		t.Fatalf("bad Fossil header: %x", header)
	}
	if got := string(read(configOffset, 33)); got != "fossil config\nfsys main config *\n" {
		t.Fatalf("bad Fossil config: %q", got)
	}
	super := read(int64(order.Uint32(header[8:]))*blockSize, 58)
	if order.Uint32(super) != 0x2340a3b1 || order.Uint64(super[14:]) != 4 {
		t.Fatalf("bad Fossil superblock: %x", super)
	}
	dataOffset := int64(order.Uint32(header[16:])) * blockSize
	address := func(entry []byte) int64 { return dataOffset + int64(order.Uint32(entry[36:]))*blockSize }
	anchor := read(dataOffset+int64(order.Uint32(super[22:]))*blockSize, 40)
	root := read(address(anchor), 120)
	active := read(address(root), 80)
	file := read(address(active), 40)
	if file[8] != 0x25 || order.Uint32(file[16:]) != uint32(len(payload)) {
		t.Fatalf("bad indirect file source: %x", file)
	}
	pointers := read(address(file), 40)
	first := dataOffset + int64(order.Uint32(pointers[16:]))*blockSize
	second := dataOffset + int64(order.Uint32(pointers[36:]))*blockSize
	body := append(read(first, blockSize), read(second, len(payload)-blockSize)...)
	if !bytes.Equal(body, payload) {
		t.Fatal("indirect scores do not resolve to the source bytes")
	}
	metadata := read(address(active[40:]), blockSize)
	firstRecord := int(order.Uint16(metadata[12:]))
	if order.Uint32(metadata) != 0x5656fc7a || order.Uint16(metadata[10:]) != 1 ||
		string(metadata[firstRecord+8:firstRecord+12]) != "file" {
		t.Fatal("directory metadata does not resolve the file name")
	}
}

func TestBuildRejectsMissingParentAndCapacityOverflow(t *testing.T) {
	entries := []Entry{
		{Path: "/", Owner: "adm", Group: "adm", Mode: Directory | 0555},
		{Path: "/missing/file", Owner: "adm", Group: "adm", Mode: 0664},
	}
	if _, err := Build(context.Background(), entries, 2<<20, ""); err == nil {
		t.Fatal("missing parent accepted")
	}
	entries[1].Path = "/file"
	entries[1].Data = bytes.NewReader(make([]byte, 2<<20))
	if _, err := Build(context.Background(), entries, 2<<20, ""); err == nil {
		t.Fatal("oversized file accepted")
	}
}
