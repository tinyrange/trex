package arm

import (
	"fmt"
)

func (c *CPU) thumb(pc uint32, code uint16) error {
	op := uint32(code)
	rd, rs := op&7, op>>3&7
	x, y := c.R[rd], c.R[rs]
	switch {
	case op < 0x1800:
		value, carry := shift(y, op>>11, op>>6&31, c.carry(), false)
		c.R[rd] = value
		c.nz(value)
		c.setCarry(carry)
	case op < 0x2000:
		rhs := c.R[op>>6&7]
		if op&(1<<10) != 0 {
			rhs = op >> 6 & 7
		}
		if op&(1<<9) != 0 {
			c.R[rd] = c.add(y, ^rhs, 1, true)
		} else {
			c.R[rd] = c.add(y, rhs, 0, true)
		}
	case op < 0x4000:
		rd, imm := op>>8&7, op&255
		switch op >> 11 & 3 {
		case 0:
			c.R[rd] = imm
			c.nz(imm)
		case 1:
			c.add(c.R[rd], ^imm, 1, true)
		case 2:
			c.R[rd] = c.add(c.R[rd], imm, 0, true)
		case 3:
			c.R[rd] = c.add(c.R[rd], ^imm, 1, true)
		}
	case op < 0x4400:
		kind := op >> 6 & 15
		switch kind {
		case 0, 8:
			x &= y
		case 1:
			x ^= y
		case 2, 3, 4, 7:
			mode := (kind - 2) & 3
			if kind == 7 {
				mode = 3
			}
			var carry uint32
			x, carry = shift(x, mode, y&255, c.carry(), true)
			c.setCarry(carry)
		case 5:
			c.R[rd] = c.add(x, y, c.carry(), true)
			return nil
		case 6:
			c.R[rd] = c.add(x, ^y, c.carry(), true)
			return nil
		case 9:
			c.R[rd] = c.add(0, ^y, 1, true)
			return nil
		case 10:
			c.add(x, ^y, 1, true)
			return nil
		case 11:
			c.add(x, y, 0, true)
			return nil
		case 12:
			x |= y
		case 13:
			x *= y
		case 14:
			x &^= y
		case 15:
			x = ^y
		}
		c.nz(x)
		if kind != 8 {
			c.R[rd] = x
		}
	case op < 0x4800:
		rd |= op >> 4 & 8
		rs = op >> 3 & 15
		x, y = c.R[rd], c.R[rs]
		if rd == 15 {
			x = pc + 4
		}
		if rs == 15 {
			y = pc + 4
		}
		switch op >> 8 & 3 {
		case 0, 2:
			if op&(1<<9) == 0 {
				y += x
			}
			if rd == 15 {
				c.branch(y, false)
			} else {
				c.R[rd] = y
			}
		case 1:
			c.add(x, ^y, 1, true)
		case 3:
			if op&(1<<7) != 0 {
				c.R[14] = (pc + 2) | 1
			}
			c.branch(y, true)
		}
	case op < 0x5000:
		return c.thumbTransfer(op>>8&7, (pc+4)&^3+(op&255)*4, 4, true, false)
	case op < 0x6000:
		address := y + c.R[op>>6&7]
		kind := op >> 9 & 7
		width := [...]int{4, 2, 1, 1, 4, 2, 1, 2}[kind]
		return c.thumbTransfer(rd, address, width, kind >= 3, kind == 3 || kind == 7)
	case op < 0x9000:
		width := 4
		if op >= 0x8000 {
			width = 2
		} else if op&(1<<12) != 0 {
			width = 1
		}
		return c.thumbTransfer(rd, y+(op>>6&31)*uint32(width), width, op&(1<<11) != 0, false)
	case op < 0xa000:
		return c.thumbTransfer(op>>8&7, c.R[13]+(op&255)*4, 4, op&(1<<11) != 0, false)
	case op < 0xb000:
		base := (pc + 4) &^ 3
		if op&(1<<11) != 0 {
			base = c.R[13]
		}
		c.R[op>>8&7] = base + (op&255)*4
	case op&0xff00 == 0xb000:
		delta := (op & 127) * 4
		if op&128 != 0 {
			delta = -delta
		}
		c.R[13] += delta
	case op&0xf600 == 0xb400:
		// Reuse the ARM block transfer modes for PUSH (DB) and POP (IA).
		if op&(1<<11) != 0 {
			return c.multiple(pc, 0x08bd0000|op&255|(op&256)<<7)
		}
		return c.multiple(pc, 0x092d0000|op&255|(op&256)<<6)
	case op < 0xc000:
		return fmt.Errorf("unsupported ARM926 Thumb operation")
	case op < 0xd000:
		return c.multiple(pc, 0x08a00000|(op&0x700)<<8|(op&0x800)<<9|op&255)
	case op < 0xe000:
		cond := op >> 8 & 15
		if cond == 15 {
			c.exception(modeSVC, 8, pc+2)
		} else if cond == 14 {
			c.exception(modeUND, 4, pc+2)
		} else if c.condition(cond) {
			c.branch(pc+4+uint32(int32(int8(op))*2), false)
		}
	case op < 0xe800:
		c.branch(pc+4+uint32(int32(op<<21)>>20), false)
	case op < 0xf000:
		target := c.R[14] + (op&2047)*2
		c.R[14] = (pc + 2) | 1
		c.branch(target&^3, true)
	case op < 0xf800:
		c.R[14] = pc + 4 + uint32(int32(op<<21)>>9)
	default:
		target := c.R[14] + (op&2047)*2
		c.R[14] = (pc + 2) | 1
		c.branch(target, false)
	}
	return nil
}

func (c *CPU) thumbTransfer(rd, address uint32, width int, load, signed bool) error {
	if !load {
		return c.store(address, width, c.R[rd], false)
	}
	value, err := c.load(address, width, false)
	if err != nil {
		return err
	}
	if signed {
		if width == 1 {
			value = uint32(int32(int8(value)))
		} else {
			value = uint32(int32(int16(value)))
		}
	}
	c.R[rd] = value
	return nil
}
