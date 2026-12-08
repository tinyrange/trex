package uefi

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/tinyrange/trex/filesystem"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestEFIReadBootVolume(t *testing.T) {
	fw, _ := externalFirmware(t)
	m := fw.machine
	payload := bytes.Repeat([]byte("FAT file content\n"), 5000)
	handle := fw.Entry().DeviceHandle
	if _, err := m.AttachBlockDevice(&starfile.Bytes{Data: make([]byte, 512)}, BlockOptions{Handle: handle}); err != nil {
		t.Fatal(err)
	}
	if err := fw.installSimpleFileSystem(handle, []filesystem.ArchiveEntry{
		{Name: "/EFI", Directory: true},
		{Name: "/EFI/Kernel", File: &starfile.Bytes{Data: payload}},
	}); err != nil {
		t.Fatal(err)
	}
	proto := m.protocols[handle][simpleFileSystemGUID]
	scratch := fw.Entry().Stack - (256 << 10)
	if status := callExternal(t, fw, "SimpleFS.OpenVolume", [10]uint64{proto, scratch}); status != 0 {
		t.Fatalf("OpenVolume: %#x", status)
	}
	root := m.read64(scratch)
	name := scratch + 64
	for i, unit := range utf16.Encode([]rune("\\efi\\KERNEL\x00")) {
		m.put(name+uint64(i)*2, binary.LittleEndian.AppendUint16(nil, unit))
	}
	if status := callExternal(t, fw, "File.Open", [10]uint64{root, scratch + 8, name, 1}); status != 0 {
		t.Fatalf("Open: %#x", status)
	}
	file := m.read64(scratch + 8)
	length, buffer := scratch+16, scratch+4096
	m.u64(length, uint64(len(payload))+100)
	if status := callExternal(t, fw, "File.Read", [10]uint64{file, length, buffer}); status != 0 ||
		m.read64(length) != uint64(len(payload)) || !bytes.Equal(m.get(buffer, uint64(len(payload))), payload) {
		t.Fatalf("Read: status %#x bytes %d", status, m.read64(length))
	}
	m.u64(length, 1)
	if status := callExternal(t, fw, "File.Read", [10]uint64{file, length, buffer}); status != 0 || m.read64(length) != 0 {
		t.Fatalf("EOF: status %#x bytes %d", status, m.read64(length))
	}
	if status := callExternal(t, fw, "File.Close", [10]uint64{file}); status != 0 || fw.simpleFS.handles[file] != nil {
		t.Fatalf("Close: %#x", status)
	}
}

func TestEFIPCIRootBusResources(t *testing.T) {
	fw, _ := externalFirmware(t)
	if err := fw.InstallPCIRootBus(0, 3); err != nil {
		t.Fatal(err)
	}
	p := fw.Entry().Stack - 4096
	if status := callExternal(t, fw, "PCIRoot.Configuration", [10]uint64{fw.pciRoot, p}); status != 0 {
		t.Fatalf("Configuration: %#x", status)
	}
	address := fw.machine.read64(p)
	desc := fw.machine.get(address, 48)
	if desc[0] != 0x8a || desc[3] != 2 || desc[46] != 0x79 ||
		binary.LittleEndian.Uint64(desc[22:]) != 3 || binary.LittleEndian.Uint64(desc[38:]) != 4 {
		t.Fatalf("bus descriptor: %x", desc)
	}
}
