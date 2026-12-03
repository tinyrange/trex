package m68k

import (
	"fmt"
	"math/bits"

	"github.com/tinyrange/trex/emulator/cpu"
)

// bitField numbers bits from the most significant bit, including fields that
// span two longs in memory or wrap around the end of a data register.
func (c *CPU) bitField(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	ext, err := extension(2)
	if err != nil {
		return err
	}
	reg, kind, mode := op&7, op>>8&7, op>>3&7
	dst := ext >> 12 & 7
	width := ext & 31
	if ext&32 != 0 {
		width = c.d[width&7] & 31
	}
	if width == 0 {
		width = 32
	}
	offset := int32(ext >> 6 & 31)
	if ext&0x800 != 0 {
		offset = int32(c.d[uint32(offset)&7])
	}
	mask := uint32(0xffffffff) >> (32 - width)
	change := kind == 2 || kind == 4 || kind == 6 || kind == 7
	var field uint32
	var addr uint32
	var buf [5]byte
	var stream uint64
	var n, shift int
	if mode == 0 {
		field = bits.RotateLeft32(c.d[reg], int(offset&31)) >> (32 - width)
	} else {
		if mode != 2 && mode < 5 {
			return fmt.Errorf("m68020: invalid bitfield EA")
		}
		base, err := c.address(m, &c.a, next, extension, 1, mode, reg, change)
		if err != nil {
			return err
		}
		addr = base + uint32(offset>>3)
		start := int(offset & 7)
		n = (start + int(width) + 7) / 8
		shift = n*8 - start - int(width)
		if err := m.ReadMemory(uint64(addr), buf[:n], cpu.Read); err != nil {
			return err
		}
		for _, v := range buf[:n] {
			stream = stream<<8 | uint64(v)
		}
		field = uint32(stream>>shift) & mask
	}
	replacement, flags := field, field
	switch kind {
	case 1:
		c.d[dst] = field
	case 2:
		replacement = field ^ mask
	case 3:
		c.d[dst] = uint32(int32(field<<(32-width)) >> (32 - width))
	case 4:
		replacement = 0
	case 5:
		c.d[dst] = uint32(offset) + uint32(bits.LeadingZeros32(field)) - (32 - width)
	case 6:
		replacement = mask
	case 7:
		replacement = c.d[dst] & mask
		flags = replacement
	}
	if change {
		if mode == 0 {
			rot := bits.RotateLeft32(c.d[reg], int(offset&31))
			rot = rot&^(mask<<(32-width)) | replacement<<(32-width)
			c.d[reg] = bits.RotateLeft32(rot, -int(offset&31))
		} else {
			stream = stream&^(uint64(mask)<<shift) | uint64(replacement)<<shift
			for i := n - 1; i >= 0; i-- {
				buf[i] = byte(stream)
				stream >>= 8
			}
			if err := m.WriteMemory(uint64(addr), buf[:n]); err != nil {
				return err
			}
		}
	}
	c.nz(flags << (32 - width))
	return nil
}
