package uefi

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/auto/adapter"
	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/filesystem/fat"
	"github.com/tinyrange/trex/filesystem/gpt"
	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/windows/guid"
)

// BootDisk describes the x64 fallback loader and its GPT block handles.
type BootDisk struct {
	Image      storage.Reader
	partitions []gpt.Partition
	espIndex   int
	espFiles   []filesystem.ArchiveEntry
	diskPath   []byte
}

// OpenBootDisk reads the ESP. diskPath contains the hardware/messaging
// prefix without an end node; an empty prefix yields a short-form HD path.
func OpenBootDisk(source storage.Reader, diskPath []byte) (*BootDisk, error) {
	partitions, err := gpt.Read(source)
	if err != nil {
		return nil, err
	}
	espGUID, _ := guid.Parse("{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}")
	var image storage.Reader
	var espIndex int
	var espFiles []filesystem.ArchiveEntry
	for i, part := range partitions {
		if part.TypeGUID != espGUID {
			continue
		}
		files, err := fat.Entries(adapter.File(part.File))
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if strings.EqualFold(file.Name, "/EFI/Boot/bootx64.efi") {
				image = file.File
				espIndex = i
				espFiles = files
				break
			}
		}
		if image != nil {
			break
		}
	}
	if image == nil {
		return nil, fmt.Errorf("uefi: GPT ESP has no EFI/Boot/bootx64.efi")
	}
	return &BootDisk{image, partitions, espIndex, espFiles, append([]byte(nil), diskPath...)}, nil
}

func (d *BootDisk) partitionPath(part gpt.Partition) []byte {
	b := append([]byte(nil), d.diskPath...)
	hd := make([]byte, 42)
	hd[0] = 4
	hd[1] = 1
	hd[2] = 42
	binary.LittleEndian.PutUint32(hd[4:], part.Index)
	binary.LittleEndian.PutUint64(hd[8:], uint64(part.StartLBA))
	binary.LittleEndian.PutUint64(hd[16:], uint64(part.EndLBA-part.StartLBA+1))
	copy(hd[24:], part.UniqueGUID[:])
	hd[40] = 2
	hd[41] = 2
	b = append(b, hd...)
	return append(b, 0x7f, 0xff, 4, 0)
}
func (d *BootDisk) ImageDevicePath() []byte { return d.partitionPath(d.partitions[d.espIndex]) }

func (d *BootDisk) Attach(f *Firmware, device block.Device, readOnly bool) error {
	disk, err := f.AttachBlockDevice(device, BlockOptions{DevicePath: append(append([]byte(nil), d.diskPath...), 0x7f, 0xff, 4, 0), ReadOnly: readOnly})
	if err != nil {
		return err
	}
	for i, part := range d.partitions {
		handle := uint64(0)
		if i == d.espIndex {
			handle = f.Entry().DeviceHandle
		}
		if _, err = f.AttachBlockPartition(disk, part.StartLBA*512, (part.EndLBA-part.StartLBA+1)*512, d.partitionPath(part), handle); err != nil {
			return err
		}
	}
	if err := f.installSimpleFileSystem(f.Entry().DeviceHandle, d.espFiles); err != nil {
		return err
	}
	return d.bootVariables(f.machine)
}

// Publish the selected fallback image as a single EFI_LOAD_OPTION. The
// BootCurrent value is volatile, while BootOrder and Boot0000 are persistent.
func (d *BootDisk) bootVariables(m *Machine) error {
	const global = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"
	file, err := fileDevicePath(m.opts.ImagePath)
	if err != nil {
		return err
	}
	device := d.ImageDevicePath()
	path := append(device[:len(device)-4], file...)
	if len(path) > 65535 {
		return fmt.Errorf("uefi: boot option device path too long")
	}
	option := make([]byte, 6)
	binary.LittleEndian.PutUint32(option, 1)
	binary.LittleEndian.PutUint16(option[4:], uint16(len(path)))
	for _, c := range "EFI System Partition\x00" {
		option = binary.LittleEndian.AppendUint16(option, uint16(c))
	}
	option = append(option, path...)
	for _, v := range []Variable{
		{Name: "Boot0000", GUID: global, Attributes: 7, Data: option},
		{Name: "BootOrder", GUID: global, Attributes: 7, Data: []byte{0, 0}},
		{Name: "BootCurrent", GUID: global, Attributes: 6, Data: []byte{0, 0}},
	} {
		if err := m.SetVariable(v); err != nil {
			return err
		}
	}
	return nil
}
