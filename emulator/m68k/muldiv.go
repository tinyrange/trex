package m68k

import (
	"math"

	"github.com/tinyrange/trex/emulator/cpu"
)

// longMultiplyDivide decodes the 68020 extension before the effective address.
// The low register contains the quotient/product and the optional second
// register contains the remainder/high product.
func (c *CPU) longMultiplyDivide(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	ext, err := extension(2)
	if err != nil {
		return err
	}
	value, err := c.sourceOperand(m, &c.a, op>>3&7, op&7, 4, next, extension)
	if err != nil {
		return err
	}
	low, high := ext>>12&7, ext&7
	signed, wide := ext&0x800 != 0, ext&0x400 != 0
	left := c.d[low]
	if op&0x40 == 0 {
		product := uint64(left) * uint64(value)
		overflow := product > math.MaxUint32
		if signed {
			p := int64(int32(left)) * int64(int32(value))
			product = uint64(p)
			overflow = p < math.MinInt32 || p > math.MaxInt32
		}
		c.d[low] = uint32(product)
		c.nz(c.d[low])
		if wide {
			c.d[high] = uint32(product >> 32)
			c.sr &^= 12
			if product == 0 {
				c.sr |= 4
			}
			if int64(product) < 0 {
				c.sr |= 8
			}
		} else if overflow {
			c.sr |= 2
		}
		return nil
	}
	if value == 0 {
		err := c.shortException(m, 5, *next, 0)
		*next = c.pc
		return err
	}
	dividend := uint64(left)
	if wide {
		dividend |= uint64(c.d[high]) << 32
	} else if signed {
		dividend = uint64(int64(int32(left)))
	}
	q, r := dividend/uint64(value), dividend%uint64(value)
	overflow := q > math.MaxUint32
	if signed {
		sq := int64(dividend) / int64(int32(value))
		q, r = uint64(sq), uint64(int64(dividend)%int64(int32(value)))
		overflow = sq < math.MinInt32 || sq > math.MaxInt32
	}
	if overflow {
		c.sr = c.sr&^1 | 2
		return nil
	}
	c.d[high], c.d[low] = uint32(r), uint32(q)
	c.nz(uint32(q))
	return nil
}
