package m68k

import "github.com/tinyrange/trex/emulator/cpu"

// decimalExtend implements register and predecrement ABCD/SBCD forms.
func (c *CPU) decimalExtend(m cpu.Memory, op, dst, src uint16, next *uint32, extension func(int) (uint32, error)) error {
	a, b := byte(c.d[dst]), byte(c.d[src])
	addresses := c.a
	var destination uint32
	if op&8 != 0 {
		source, err := c.address(m, &addresses, next, extension, 1, 4, src, false)
		if err != nil {
			return err
		}
		destination, err = c.address(m, &addresses, next, extension, 1, 4, dst, true)
		if err != nil {
			return err
		}
		var value [1]byte
		if err := c.read(m, source, value[:], cpu.Read); err != nil {
			return err
		}
		b = value[0]
		if err := c.read(m, destination, value[:], cpu.Read); err != nil {
			return err
		}
		a = value[0]
	}

	x := int(c.sr >> 4 & 1)
	var result int
	var carry bool
	if op>>12 == 12 {
		result = int(a) + int(b) + x
		if int(a&15)+int(b&15)+x > 9 {
			result += 6
		}
		carry = result > 0x99
		if carry {
			result += 0x60
		}
	} else {
		result = int(a) - int(b) - x
		carry = result < 0
		if int(a&15)-int(b&15)-x < 0 {
			result -= 6
		}
		if carry {
			result -= 0x60
		}
	}
	value := byte(result)
	if op&8 != 0 {
		if err := m.WriteMemory(uint64(destination), []byte{value}); err != nil {
			return err
		}
		c.a = addresses
	} else {
		c.d[dst] = c.d[dst]&^0xff | uint32(value)
	}
	c.sr &^= 0x11
	if carry {
		c.sr |= 0x11
	}
	if value != 0 {
		c.sr &^= 4 // Z is cumulative across consecutive packed digits.
	}
	return nil
}
