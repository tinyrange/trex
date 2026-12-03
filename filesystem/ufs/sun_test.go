package ufs

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/filesystem/unixfs"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestSunFFSDoubleIndirectAndSummaries(t *testing.T) {
	payload := bytes.Repeat([]byte("sunffs"), 800001)
	file := unixfs.Entry{Path: "etc/payload", Mode: unixfs.Regular | 0755, UID: 321, GID: 43, Data: bytes.NewReader(payload)}
	link := file
	link.Path = "alias"
	link.Data = nil
	link.Hardlink = true
	link.Target = file.Path
	image, err := Build(context.Background(), []unixfs.Entry{file, link, {Path: "dev/sd0a", Mode: unixfs.Block | 0600, Major: 7}}, BuildOptions{Layout: "sun", Size: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	volume, err := Open(starfile.NewReader("sun", image), 100, 10000)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]Entry{}
	for _, entry := range volume.Entries {
		paths[entry.Path] = entry
	}
	data, err := starfile.ReadAll(paths["/etc/payload"].Data)
	if err != nil || !bytes.Equal(data, payload) || paths["/alias"].Inode != paths["/etc/payload"].Inode || paths["/alias"].Links != 2 || paths["/alias"].UID != 321 || paths["/dev/sd0a"].Device != 7<<8 || paths["/"].Links != 4 {
		t.Fatal("Sun inode metadata or double-indirect file differs", err)
	}
	var totals [4]uint32
	for group := 0; group < 4; group++ {
		var cg [2048]byte
		if _, err := image.ReadAt(cg[:], int64(group*2<<20)+24*1024); err != nil {
			t.Fatal(err)
		}
		blocks, frags := 0, 0
		for i := 0; i < 2048; i += 4 {
			n := 0
			for j := i; j < i+4; j++ {
				if cg[984+j/8]&(1<<uint(j%8)) != 0 {
					n++
				}
			}
			if n == 4 {
				blocks++
			} else {
				frags += n
			}
		}
		if uint32(blocks) != binary.BigEndian.Uint32(cg[28:]) || uint32(frags) != binary.BigEndian.Uint32(cg[36:]) {
			t.Fatal("free map disagrees with summary")
		}
		for i := range totals {
			totals[i] += binary.BigEndian.Uint32(cg[24+i*4:])
		}
	}
	var sb [2048]byte
	if _, err := image.ReadAt(sb[:], 8192); err != nil {
		t.Fatal(err)
	}
	for i, n := range totals {
		if binary.BigEndian.Uint32(sb[192+i*4:]) != n {
			t.Fatalf("superblock summary field %d", i)
		}
	}
}

// Solaris on Sun-4 faults in an entire 8 KiB VM page for executable and
// kernel-module mappings. Both halves of a page must share a filesystem block.
func TestSolarisSPARCPageGeometry(t *testing.T) {
	data := make([]byte, 200<<10)
	for i := range data {
		data[i] = byte(i/4096 + 1)
	}
	image, err := Build(context.Background(), []unixfs.Entry{{Path: "module", Mode: unixfs.Regular | 0555, Data: bytes.NewReader(data)}}, BuildOptions{Layout: "solaris-sparc", Size: 4 << 20, Timestamp: 12345})
	if err != nil {
		t.Fatal(err)
	}
	var sb [2048]byte
	if _, err := image.ReadAt(sb[:], 8192); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(sb[48:]) != 8192 || binary.BigEndian.Uint32(sb[116:]) != 2048 || sb[209] != 1 || binary.BigEndian.Uint32(sb[1336:])+binary.BigEndian.Uint32(sb[32:]) != 0x7c269d38 {
		t.Fatal("wrong Solaris SPARC superblock geometry or filesystem state")
	}
	volume, err := Open(starfile.NewReader("root", image), 100, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range volume.Entries {
		if e.Path == "/module" {
			got, err := starfile.ReadAll(e.Data)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatal("module data differs", err)
			}
			return
		}
	}
	t.Fatal("module missing")
}

func TestSolarisX86DeviceInode(t *testing.T) {
	img, err := Build(context.Background(), []unixfs.Entry{{Path: "null", Mode: unixfs.Character | 0666, Major: 13, Minor: 2, UID: 14, GID: 3}}, BuildOptions{Layout: "solaris-x86", Size: 2 << 20})
	if err != nil {
		t.Fatal(err)
	}
	v, err := Open(starfile.NewReader("i86pc", img), 10, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range v.Entries {
		if e.Path != "/null" {
			continue
		}
		var raw [128]byte
		if _, err := img.ReadAt(raw[:], 32*1024+int64(e.Inode)*128); err != nil {
			t.Fatal(err)
		}
		le := binary.LittleEndian
		if e.Device != 0xd02 || le.Uint32(raw[44:]) != 0xd02 || le.Uint32(raw[40:]) != 0 || le.Uint32(raw[116:]) != 14 || le.Uint32(raw[120:]) != 3 || e.UID != 14 || e.GID != 3 {
			t.Fatal("incorrect Solaris x86 special inode", e)
		}
		return
	}
	t.Fatal("missing null device")
}
