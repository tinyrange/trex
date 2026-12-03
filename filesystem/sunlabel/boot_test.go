package sunlabel

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/filesystem/ufs"
	"github.com/tinyrange/trex/filesystem/unixfs"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestSun3BootTableReadsInstalledLoader(t *testing.T) {
	// Cross direct block pointers, a cylinder group and multiple 255-sector
	// runs. The last partial word must be zero-padded in the additive checksum.
	payload := bytes.Repeat([]byte{1, 2, 3, 4, 8}, 420001)
	fs, err := ufs.Build(context.Background(), []unixfs.Entry{{Path: "boot", Mode: unixfs.Regular | 0755, Data: bytes.NewReader(payload)}}, ufs.BuildOptions{Size: 4 << 20, Layout: "sun"})
	if err != nil {
		t.Fatal(err)
	}
	proto := make([]byte, 32+0x10c)
	be := binary.BigEndian
	be.PutUint32(proto, 0x20107)
	be.PutUint32(proto[4:], 0x10c)
	be.PutUint32(proto[32:], 0x4efa010a)
	table, err := BootBlock(&starfile.Bytes{Data: proto}, starfile.NewReader("test UFS", fs))
	if err != nil {
		t.Fatal(err)
	}
	var loaded []byte
	for i := 4; i < 0x104; i += 4 {
		word := be.Uint32(table[i:])
		if word == 0 {
			break
		}
		sector, count := word>>8, word&255
		if count == 0 {
			t.Fatal("empty sector run")
		}
		data := make([]byte, 512*count)
		if _, err := fs.ReadAt(data, int64(sector)*512); err != nil {
			t.Fatal(err)
		}
		loaded = append(loaded, data...)
	}
	size := be.Uint32(table[0x104:])
	if int(size) != len(payload) || len(loaded) != ((len(payload)+511)&^511) || !bytes.Equal(loaded[:size], payload) {
		t.Fatal("boot table loaded incorrect file")
	}
	var sum uint32
	for i := 0; i < int(size); i += 4 {
		sum += be.Uint32(loaded[i:])
	}
	if sum != be.Uint32(table[0x108:]) {
		t.Fatalf("incorrect checksum for %d bytes", size)
	}
}

func TestSun386iBootBlockReadsInstalledLoader(t *testing.T) {
	payload := bytes.Repeat([]byte{7, 6, 5, 4, 3}, 10001)
	fs, err := ufs.Build(context.Background(), []unixfs.Entry{{Path: "boot", Mode: unixfs.Regular | 0755, Data: bytes.NewReader(payload)}}, ufs.BuildOptions{Size: 4 << 20, Layout: "sun386i"})
	if err != nil {
		t.Fatal(err)
	}
	// The executable contains initialized text and data at adjacent linked
	// addresses. The primary loads little-endian sector/count words at byte 7.
	const start = 0x57000
	const textOffset = 128
	const textSize = 272
	proto := make([]byte, textOffset+textSize+4)
	le := binary.LittleEndian
	le.PutUint16(proto, 0x14c)
	le.PutUint16(proto[2:], 2)
	le.PutUint16(proto[16:], 28)
	le.PutUint16(proto[20:], 0x107)
	for i, name := range []string{".text", ".data"} {
		h := proto[48+40*i:]
		copy(h, name)
		le.PutUint32(h[8:], start+uint32(i*textSize))
		le.PutUint32(h[16:], []uint32{textSize, 4}[i])
		le.PutUint32(h[20:], uint32(textOffset+i*textSize))
	}
	copy(proto[textOffset:], []byte{0xfa, 0xfc, 0xe9, 9, 1, 0, 0})
	code, err := BootBlock(&starfile.Bytes{Data: proto}, starfile.NewReader("root", fs))
	if err != nil {
		t.Fatal(err)
	}
	size := le.Uint32(code[263:])
	var boot []byte
	for pos := 7; pos < 263; pos += 4 {
		record := le.Uint32(code[pos:])
		if record == 0 {
			break
		}
		part := make([]byte, (record>>24)*512)
		if _, err := fs.ReadAt(part, int64(record&0xffffff)*512); err != nil {
			t.Fatal(err)
		}
		boot = append(boot, part...)
	}
	if size != uint32(len(payload)) || len(boot) < int(size) || !bytes.Equal(boot[:size], payload) {
		t.Fatal("installed sector map does not reproduce /boot")
	}
	var sum uint32
	for pos := uint32(0); pos < size; pos += 4 {
		sum += le.Uint32(boot[pos:])
	}
	if sum != le.Uint32(code[267:]) {
		t.Fatal("incorrect little-endian bootstrap checksum")
	}
}
