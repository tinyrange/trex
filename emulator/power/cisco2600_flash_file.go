package power

import (
	"fmt"
	"io"

	"github.com/tinyrange/trex/filesystem/ciscoflash"
	"github.com/tinyrange/trex/storage"
)

func (f *cisco2600Flash) Size() int64 { return cisco2600FlashSize }

// ReadAt reads the flash array directly, independent of the current chip
// command mode. It is used by the replacement ROM monitor.
func (f *cisco2600Flash) ReadAt(data []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fmt.Errorf("power: invalid flash offset")
	}
	var count int
	for count < len(data) && offset < f.Size() {
		pageIndex, inPage := uint32(offset/ciscoFlashPage), int(offset%ciscoFlashPage)
		n := min(len(data)-count, ciscoFlashPage-inPage)
		if page, ok := f.pages[pageIndex]; ok {
			copy(data[count:count+n], page[inPage:])
		} else {
			for i := range data[count : count+n] {
				data[count+i] = 0xff
			}
		}
		count += n
		offset += int64(n)
	}
	if count != len(data) {
		return count, io.EOF
	}
	return count, nil
}

// SeedCisco2600Flash appends one Class B file before the machine starts.
// No data is published if reading the source fails.
func (m *Machine) SeedCisco2600Flash(name string, source storage.Reader) error {
	b := m.cisco2600
	if b == nil || b.flash == nil || m.instructions != 0 || b.rommon.started {
		return fmt.Errorf("power: Cisco 2600 flash provisioning requires a cold machine")
	}
	if source == nil || source.Size() <= 0 {
		return fmt.Errorf("power: Cisco 2600 flash requires a nonempty file")
	}
	files, err := ciscoflash.Open(b.flash)
	if err != nil {
		return err
	}
	offset := int64(0)
	for _, file := range files {
		if file.Name == name && !file.Deleted {
			return fmt.Errorf("power: flash:%s already exists", name)
		}
		offset = file.Offset + ciscoflash.HeaderSize + storage.Align(file.Data.Size(), 4)
	}
	// IOS leaves the final word erased as an end-of-directory marker.
	if source.Size() > b.flash.Size()-offset-ciscoflash.HeaderSize-4 {
		return fmt.Errorf("power: image does not fit Cisco 2600 system flash")
	}
	length := source.Size()
	flash := b.flash.clone()
	var data [ciscoFlashPage]byte
	dataOffset := offset + ciscoflash.HeaderSize
	for from := int64(0); from < length; {
		n := int(min(int64(len(data)), length-from))
		if _, err := source.ReadAt(data[:n], from); err != nil {
			return err
		}
		flash.seedBytes(dataOffset+from, data[:n])
		from += int64(n)
	}
	checksum, err := ciscoflash.Checksum(io.NewSectionReader(flash, dataOffset, length))
	if err != nil {
		return err
	}
	header, err := ciscoflash.Header(name, uint32(length), checksum)
	if err != nil {
		return err
	}
	flash.seedBytes(offset, header[:])
	b.flash = flash
	return nil
}

func (f *cisco2600Flash) seedBytes(offset int64, data []byte) {
	for len(data) != 0 {
		pageIndex, inPage := uint32(offset/ciscoFlashPage), int(offset%ciscoFlashPage)
		page, ok := f.pages[pageIndex]
		if !ok {
			for i := range page {
				page[i] = 0xff
			}
		}
		n := copy(page[inPage:], data)
		f.pages[pageIndex] = page
		offset += int64(n)
		data = data[n:]
	}
}
