package power

import (
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

// romRegion owns an immutable copy of firmware supplied by the caller.
type romRegion struct {
	base uint64
	data []byte
}

// MapROM installs read-only firmware on the physical bus outside main RAM.
func (m *Machine) MapROM(address uint64, source storage.Reader) error {
	if source == nil {
		return fmt.Errorf("power: ROM file is required")
	}
	size := source.Size()
	if address < uint64(len(m.Mem)) || address >= 1<<60 || address&4095 != 0 ||
		size <= 0 || size&4095 != 0 || uint64(size) > 1<<60-address || uint64(size) > uint64(^uint(0)>>1) {
		return fmt.Errorf("power: invalid ROM mapping at %#x (size %#x)", address, size)
	}
	end := address + uint64(size)
	for _, window := range m.windows {
		if window.PhysicalAlias && address < window.Effective+window.Size && window.Effective < end {
			return fmt.Errorf("power: ROM overlaps a physical RAM alias")
		}
	}
	for _, region := range m.roms {
		if address < region.base+uint64(len(region.data)) && region.base < end {
			return fmt.Errorf("power: ROM mappings overlap")
		}
	}
	data := make([]byte, int(size))
	count, err := source.ReadAt(data, 0)
	if count != len(data) || (err != nil && err != io.EOF) {
		return fmt.Errorf("power: cannot read complete ROM (%d of %d bytes, error %v)", count, len(data), err)
	}
	m.roms = append(m.roms, romRegion{base: address, data: data})
	m.hptGen++
	return nil
}

func (m *Machine) romBytes(address uint64, size int) []byte {
	for _, region := range m.roms {
		if address < region.base {
			continue
		}
		offset := address - region.base
		if offset < uint64(len(region.data)) && uint64(size) <= uint64(len(region.data))-offset {
			return region.data[offset : offset+uint64(size)]
		}
	}
	return nil
}
