package power

import (
	"fmt"
	"slices"
)

const (
	cisco2600NVRAMBase = 0x67c00000
	cisco2600NVRAMSize = 32 << 10
)

// ReadCisco2600NVRAM returns the contents of the nonvolatile configuration
// memory. The returned bytes can seed another machine across a cold boot.
func (m *Machine) ReadCisco2600NVRAM() ([]byte, error) {
	if m.cisco2600 == nil {
		return nil, fmt.Errorf("power: no Cisco 2600 board attached")
	}
	return slices.Clone(m.cisco2600.nvram[:]), nil
}

// SeedCisco2600NVRAM initializes the board from a previously saved image.
func (m *Machine) SeedCisco2600NVRAM(data []byte) error {
	if m.cisco2600 == nil || m.instructions != 0 {
		return fmt.Errorf("power: NVRAM can only be seeded on a fresh Cisco 2600")
	}
	if len(data) != cisco2600NVRAMSize {
		return fmt.Errorf("power: Cisco 2600 NVRAM requires %d bytes", cisco2600NVRAMSize)
	}
	copy(m.cisco2600.nvram[:], data)
	return nil
}

func (b *cisco2600Board) accessNVRAM(address uint64, size int, write bool, value uint64) (uint64, bool) {
	offset := address - cisco2600NVRAMBase
	if offset >= 4*cisco2600NVRAMSize || (size != 1 && size != 2 && size != 4) || offset%uint64(size) != 0 {
		return 0, false
	}
	if offset%4 != 0 {
		return 0, true
	}
	shift := 8 * (size - 1)
	if write {
		b.nvram[offset/4] = byte(value >> shift)
	}
	return uint64(b.nvram[offset/4]) << shift, true
}
