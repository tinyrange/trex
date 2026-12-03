package m68k

// shiftRegister implements the byte, word and long register shifts and rotates.
func (c *CPU) shiftRegister(op uint16) {
	size := 1 << (op >> 6 & 3)
	width := uint(size * 8)
	sign := uint32(1) << (width - 1)
	mask := sign | (sign - 1)
	reg, count := op&7, uint32(op>>9&7)
	if op&0x20 != 0 {
		count = c.d[count] & 63
	} else if count == 0 {
		count = 8
	}
	kind, left := op>>3&3, op&0x100 != 0
	value := c.d[reg] & mask
	x := c.sr&16 != 0
	carry, overflow := false, false
	for i := uint32(0); i < count; i++ {
		negative := value&sign != 0
		if left {
			carry = negative
			value = value << 1 & mask
			if kind == 2 && x || kind == 3 && carry {
				value |= 1
			}
			if kind == 0 && negative != (value&sign != 0) {
				overflow = true
			}
		} else {
			carry = value&1 != 0
			value >>= 1
			if kind == 0 && negative || kind == 2 && x || kind == 3 && carry {
				value |= sign
			}
		}
		if kind != 3 {
			x = carry
		}
	}
	c.d[reg] = c.d[reg]&^mask | value
	c.nz(value << (32 - width))
	c.sr &^= 16
	if x {
		c.sr |= 16
	}
	if carry || count == 0 && kind == 2 && x {
		c.sr |= 1
	}
	if overflow {
		c.sr |= 2
	}
}
