package ibmidasd

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestColdIFSStreamAndOpenSysRoot(t *testing.T) {
	const root, file, owner, filesystem = 0x31000000, 0x32000000, 0x33000000, 0xb047a39100000065
	const created = 0xb047a39100008000
	payload := bytes.Repeat([]byte{0xa5}, PageBytes+17)
	link, stream, err := NewIFSStream(IFSStreamPlacement{Name: "stage1", Address: file, Slot: root + 0x1000,
		Filesystem: filesystem, Owner: owner, Created: created, FileNumber: 0x601, Mode: 0o755, CCSID: 819}, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	image := make([]byte, stream.Size())
	if _, err := stream.ReadAt(image, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if stream.Size() != 3*PageBytes || be.Uint64(image[0xe8:]) != root+0x1000 ||
		be.Uint32(link[0x9c:]) != 0x81ed || be.Uint32(link[0xcc:]) != 819 ||
		be.Uint64(image[0x298:]) != uint64(len(payload)) ||
		!bytes.Equal(image[PageBytes:PageBytes+len(payload)], payload) {
		t.Fatal("wrong stream metadata or data")
	}
	dir, err := NewIFSOpenSysRoot(root, owner, filesystem, created, [][]byte{link})
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, dir.Size())
	if _, err := dir.ReadAt(header, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint32(header[0x3e:]) != 0x16 || be.Uint32(header[0xda0+0xf8:]) != 0x88008000 ||
		!bytes.Equal(header[0x1000:0x1130], link) {
		t.Fatal("QOpenSys root lost its case-sensitive settings or file link")
	}
}

func TestIFSDirectoryLinkTable(t *testing.T) {
	const directory, parent = 0x14880b89a7000000, 0x04397173a3000000
	table, err := IFSDirectoryLinkTable(directory, parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, table.Size())
	if _, err = table.ReadAt(body, 0); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(body)); got != "5707677a5b94f958bb09956485115fda8aa6401f231a269193ecbff0146b839c" {
		t.Fatal("empty directory table", got)
	}
	row := make([]byte, 0x130)
	be := binary.BigEndian
	be.PutUint64(row, 0x52000000)
	be.PutUint16(row[8:], 'a')
	be.PutUint32(row[0x50:], 2)
	be.PutUint32(row[0x54:], 1200)
	be.PutUint16(row[0x4e:], 0x1e01)
	be.PutUint64(row[0x118:], directory+0x1000)
	be.PutUint64(row[0x120:], directory+0x1000)
	table, err = IFSDirectoryLinkTable(directory, parent, [][]byte{row})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = table.ReadAt(body, 0); err != nil || be.Uint32(body[0xcd0-0xc20+0x38:]) != 3 || be.Uint64(body[0x1000-0xc20:]) != 0x52000000 {
		t.Fatal("single entry", err)
	}
	be.PutUint16(row[8:], '.')
	if _, err := IFSDirectoryLinkTable(directory, parent, [][]byte{row}); err == nil {
		t.Fatal("duplicate dot entry")
	}
}

func TestNewIFSDirectory(t *testing.T) {
	// A newly created /QIBM/UserData/LicenseDoc on an independent RS540 IPL.
	const address = 0x14880b89a7000000
	const slot = 0x04397173a3001130
	be := binary.BigEndian
	p := IFSDirectoryPlacement{Name: "LicenseDoc", Address: address, Slot: slot, Filesystem: 0xb0479f6c00000065, FileNumber: 0xf6,
		Created: 0xb047a390e0e59000, Changed: 0xb047a390e1141002, Modified: 0xb047a390e0e59000, Accessed: 0xb047a390e0e59000}
	link, err := NewIFSDirectoryLink(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(link)); got != "dc913d68d58ff4f95e4e665dfd304e6d23cedcee0b842cdc156c2659a49129a7" {
		t.Fatal("parent directory entry", got)
	}
	data, err := NewIFSDirectory(link, nil, 0x0a2eb57715000000, 0x16c0d11f9e000b40, 0xf812f915bb021100, 0x3810)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, data.Size())
	if _, err = data.ReadAt(body, 0); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(body)); got != "d193c44d63e4849f7933dffb52f2f3551eeb6798f9d86c964ce72f8eddb062be" {
		t.Fatal("complete new directory", got)
	}
	be.PutUint64(link[0x120:], slot+304)
	if _, err := NewIFSDirectory(link, nil, 0x0a2eb57715000000, 0, 0, 0x3810); err == nil {
		t.Fatal("directory with inconsistent parent link accepted")
	}
}

func TestExpandedIFSDirectory(t *testing.T) {
	const address, parent, owner, filesystem = 0x31000000, 0x32000000, 0x33000000, 0xb047a39100000065
	const count, size = 182, 16 * PageBytes
	dir, err := NewIFSDirectoryLink(IFSDirectoryPlacement{Name: "bin", Address: address, Slot: parent + 0x1000,
		Filesystem: filesystem, FileNumber: 1, Entries: count})
	if err != nil {
		t.Fatal(err)
	}
	entries := make([][]byte, 0, count)
	for i := range count {
		link, err := NewIFSDirectoryLink(IFSDirectoryPlacement{Name: fmt.Sprintf("entry-%03d", i),
			Address: uint64(0x300+i) << 24, Slot: address + 0x1000 + uint64(i)*ifsLinkWidth,
			Filesystem: filesystem, FileNumber: uint32(i + 2)})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, link)
	}
	image, err := NewIFSDirectory(dir, entries, owner, 0, 0, 0x3810)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, image.Size())
	if _, err := image.ReadAt(body, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	section := body[ifsLinkSectionOffset:]
	if image.Size() != size || int(be.Uint16(body[2:]))*512 != size ||
		be.Uint64(dir[0x80:]) != size || be.Uint64(dir[0xd0:]) != size ||
		be.Uint32(section[0x18:]) != ifsInitialDirectorySize || be.Uint32(section[0x1c:]) != size ||
		be.Uint32(section[0x30:]) != 203 || be.Uint32(section[0x38:]) != count+2 {
		t.Fatal("inconsistent expanded directory geometry")
	}
	for _, i := range []int{13, count - 1} {
		slot := 0x1000 + i*ifsLinkWidth
		if !bytes.Equal(body[slot:slot+ifsLinkWidth], entries[i]) {
			t.Fatalf("link at %#x does not match", slot)
		}
	}
}

func TestIFSSystemRoot(t *testing.T) {
	const address = 0x015bb88dae000000
	const owner = 0x0a2eb57715000000
	const fs = 0xb0479f6c00000065
	const tod = 0xb0479f8714a7c000
	child, err := NewIFSDirectoryLink(IFSDirectoryPlacement{Name: "QIBM", Address: 0x351da7cf0d000000, Slot: address + 0x1000, Filesystem: fs,
		FileNumber: 0x26, Created: tod, Changed: tod, Modified: tod, Accessed: tod})
	if err != nil {
		t.Fatal(err)
	}
	root, err := NewIFSSystemRoot(address, owner, fs, tod, [][]byte{child})
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, root.Size())
	if _, err := root.ReadAt(body, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	dot := body[0xda0:0xed0]
	if be.Uint64(body[0xe8:]) != address+0xda0 || body[0x210] != 0xc0 || be.Uint64(body[0x750:]) != 0 ||
		be.Uint64(dot) != address || be.Uint16(dot[8:]) != '.' || dot[0x4b] != 0x80 || be.Uint32(dot[0x9c:]) != 0x45c7 ||
		be.Uint32(dot[0xe0:]) != 0x15 || be.Uint64(dot[0xe4:]) != fs || be.Uint32(dot[0xf4:]) != 3 ||
		be.Uint64(body[0xed0:]) != address || be.Uint64(body[0x1000:]) != be.Uint64(child) {
		t.Fatal("inconsistent system root and child entries")
	}
}
