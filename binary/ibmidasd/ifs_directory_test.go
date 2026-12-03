package ibmidasd

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"
)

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
