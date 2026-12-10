package arm

import (
	"fmt"
	"math/bits"
)

func (c *CPU) arm(pc, op uint32) error {
	if op>>28 == 15 {
		if op>>25&7 == 5 { // BLX immediate
			c.R[14] = pc + 4
			delta := uint32(int32(op<<8)>>6) | (op>>23)&2
			c.branch((pc+8+delta)|1, true)
		}
		return nil
	}
	switch op & 0x0ffffff0 {
	case 0x012fff10, 0x012fff30: // BX, BLX register
		target := c.reg(op&15, pc)
		if op&32 != 0 {
			c.R[14] = pc + 4
		}
		c.branch(target, true)
		return nil
	}
	switch {
	case op&0x0fbf0fff == 0x010f0000: // MRS
		value := c.CPSR
		if op&(1<<22) != 0 {
			value = c.saved[bank(c.CPSR)]
		}
		c.R[op>>12&15] = value
		return nil
	case op&0x0fb0fff0 == 0x0120f000 || op&0x0fb0f000 == 0x0320f000: // MSR
		return c.msr(pc, op)
	case op&0x0fff0ff0 == 0x016f0f10: // CLZ
		c.R[op>>12&15] = uint32(bits.LeadingZeros32(c.reg(op&15, pc)))
		return nil
	case op&0x0fb00ff0 == 0x01000090: // SWP/SWPB
		width := 4
		if op&(1<<22) != 0 {
			width = 1
		}
		address := c.reg(op>>16&15, pc)
		value, err := c.load(address, width, false)
		if err != nil {
			return err
		}
		if err := c.store(address, width, c.reg(op&15, pc), false); err != nil {
			return err
		}
		c.R[op>>12&15] = value
		return nil
	case op&0x0fc000f0 == 0x00000090 || op&0x0f8000f0 == 0x00800090:
		c.multiply(op)
		return nil
	case op&0x0f900090 == 0x01000080:
		return c.multiplyDSP(op)
	case op&0x0e000090 == 0x00000090:
		return c.extraTransfer(pc, op)
	}
	switch op >> 25 & 7 {
	case 0, 1:
		return c.dataProcessing(pc, op)
	case 2, 3:
		return c.transfer(pc, op)
	case 4:
		return c.multiple(pc, op)
	case 5:
		if op&(1<<24) != 0 {
			c.R[14] = pc + 4
		}
		c.branch(pc+8+uint32(int32(op<<8)>>6), false)
	case 6:
		c.exception(modeUND, 4, pc+4)
	case 7:
		if op&(1<<24) != 0 {
			c.exception(modeSVC, 8, pc+4)
		} else if op&(1<<4) != 0 && op>>8&15 == 15 && c.CPSR&31 != modeUser {
			return c.cp15(op)
		} else {
			c.exception(modeUND, 4, pc+4)
		}
	}
	return nil
}

func (c *CPU) multiplyDSP(op uint32) error {
	kind := op >> 21 & 3
	rd, ra, rs, rm := op>>16&15, op>>12&15, op>>8&15, op&15
	x, y := op>>5&1, op>>6&1
	word := kind == 1
	long := kind == 2
	accumulate := kind == 0 || (word && x == 0)
	if rd == 15 || rs == 15 || rm == 15 || (long && ra == rd) ||
		((long || accumulate) && ra == 15) || (!long && !accumulate && ra != 0) {
		return fmt.Errorf("invalid ARM signed DSP multiply registers")
	}
	left := int64(int16(c.R[rm] >> (16 * x)))
	if word {
		left = int64(int32(c.R[rm]))
	}
	right := int64(int16(c.R[rs] >> (16 * y)))
	result := left * right
	if word {
		result >>= 16
	}
	if long {
		total := uint64(c.R[rd])<<32 | uint64(c.R[ra])
		total += uint64(result)
		c.R[ra], c.R[rd] = uint32(total), uint32(total>>32)
		return nil
	}
	if accumulate {
		result += int64(int32(c.R[ra]))
		if result != int64(int32(result)) {
			c.CPSR |= flagQ
		}
	}
	c.R[rd] = uint32(result)
	return nil
}

func (c *CPU) msr(pc, op uint32) error {
	value := c.reg(op&15, pc)
	if op&(1<<25) != 0 {
		value = bits.RotateLeft32(op&255, -2*int(op>>8&15))
	}
	mask := uint32(0)
	for i := uint32(0); i < 4; i++ {
		if op&(1<<(16+i)) != 0 {
			mask |= 255 << (i * 8)
		}
	}
	if op&(1<<22) != 0 {
		b := bank(c.CPSR)
		if b != 0 {
			c.saved[b] = c.saved[b]&^mask | value&mask
		}
		return nil
	}
	if c.CPSR&31 == modeUser {
		mask &= 0xf8000000
	}
	c.setStatus(c.CPSR&^mask | value&mask)
	return nil
}

func (c *CPU) operand(pc, op uint32) (uint32, uint32) {
	carry := c.carry()
	if op&(1<<25) != 0 {
		rotation := int(op>>8&15) * 2
		value := bits.RotateLeft32(op&255, -rotation)
		if rotation != 0 {
			carry = value >> 31
		}
		return value, carry
	}
	value := c.reg(op&15, pc)
	register := op&(1<<4) != 0
	amount := op >> 7 & 31
	if register {
		amount = c.reg(op>>8&15, pc) & 255
		if op&15 == 15 {
			value += 4
		}
	}
	return shift(value, op>>5&3, amount, carry, register)
}

func (c *CPU) dataProcessing(pc, op uint32) error {
	kind, rn, rd := op>>21&15, op>>16&15, op>>12&15
	s := op&(1<<20) != 0
	test := kind >= 8 && kind <= 11
	if test && !s {
		return fmt.Errorf("unsupported ARM data instruction")
	}
	x := c.reg(rn, pc)
	y, carry := c.operand(pc, op)
	arithmetic := true
	flags := s && (rd != 15 || test)
	var r uint32
	switch kind {
	case 0, 8:
		r, arithmetic = x&y, false
	case 1, 9:
		r, arithmetic = x^y, false
	case 2, 10:
		r = c.add(x, ^y, 1, flags)
	case 3:
		r = c.add(y, ^x, 1, flags)
	case 4, 11:
		r = c.add(x, y, 0, flags)
	case 5:
		r = c.add(x, y, c.carry(), flags)
	case 6:
		r = c.add(x, ^y, c.carry(), flags)
	case 7:
		r = c.add(y, ^x, c.carry(), flags)
	case 12:
		r, arithmetic = x|y, false
	case 13:
		r, arithmetic = y, false
	case 14:
		r, arithmetic = x&^y, false
	case 15:
		r, arithmetic = ^y, false
	}
	if flags && !arithmetic {
		c.nz(r)
		c.setCarry(carry)
	}
	if test {
		return nil
	}
	if rd != 15 {
		c.R[rd] = r
		return nil
	}
	if s && bank(c.CPSR) != 0 {
		c.setStatus(c.saved[bank(c.CPSR)])
	}
	c.branch(r, false)
	return nil
}

func (c *CPU) multiply(op uint32) {
	rm, rs := c.R[op&15], c.R[op>>8&15]
	hi, lo := op>>16&15, op>>12&15
	ls := op&(1<<20) != 0
	acc := op&(1<<21) != 0
	if op&(1<<23) == 0 {
		result := rm * rs
		if acc {
			result += c.R[lo]
		}
		c.R[hi] = result
		if ls {
			c.nz(result)
		}
		return
	}
	value := uint64(rm) * uint64(rs)
	if op&(1<<22) != 0 {
		value = uint64(int64(int32(rm)) * int64(int32(rs)))
	}
	if acc {
		value += uint64(c.R[hi])<<32 | uint64(c.R[lo])
	}
	c.R[hi], c.R[lo] = uint32(value>>32), uint32(value)
	if ls {
		c.nz(uint32(value >> 32))
		if value != 0 {
			c.CPSR &^= flagZ
		}
	}
}

func (c *CPU) transfer(pc, op uint32) error {
	pre, writeback := op&(1<<24) != 0, op&(1<<21) != 0
	rd, rn := op>>12&15, op>>16&15
	offset := op & 0xfff
	if op&(1<<25) != 0 {
		if op&16 != 0 {
			return fmt.Errorf("unsupported ARM register offset")
		}
		offset, _ = shift(c.reg(op&15, pc), op>>5&3, op>>7&31, c.carry(), false)
	}
	base := c.reg(rn, pc)
	if op&(1<<23) == 0 {
		offset = -offset
	}
	address := base
	if pre {
		address += offset
	}
	width := 4
	if op&(1<<22) != 0 {
		width = 1
	}
	load := op&(1<<20) != 0
	if load {
		value, err := c.load(address, width, !pre && writeback)
		if err != nil {
			return err
		}
		if rd == 15 {
			c.branch(value, true)
		} else {
			c.R[rd] = value
		}
	} else {
		value := c.reg(rd, pc)
		if rd == 15 {
			value += 4
		}
		if err := c.store(address, width, value, !pre && writeback); err != nil {
			return err
		}
	}
	if (writeback || !pre) && (!load || rn != rd) {
		c.R[rn] = base + offset
	}
	return nil
}

func (c *CPU) extraTransfer(pc, op uint32) error {
	pre, writeback := op&(1<<24) != 0, op&(1<<21) != 0
	rd, rn := op>>12&15, op>>16&15
	load := op&(1<<20) != 0
	offset := c.reg(op&15, pc)
	if op&(1<<22) != 0 {
		offset = op>>4&0xf0 | op&15
	}
	if op&(1<<23) == 0 {
		offset = -offset
	}
	base, address := c.reg(rn, pc), c.reg(rn, pc)
	if pre {
		address += offset
	}
	switch kind := op >> 5 & 3; {
	case kind == 0:
		return fmt.Errorf("unsupported ARM extra transfer")
	case !load && kind == 1:
		if err := c.store(address, 2, c.reg(rd, pc), false); err != nil {
			return err
		}
	case !load:
		if rd&1 != 0 || rd >= 14 {
			return fmt.Errorf("invalid ARM doubleword register pair")
		}
		for i := uint32(0); i < 2; i++ {
			if kind == 2 {
				value, err := c.load(address+i*4, 4, false)
				if err != nil {
					return err
				}
				c.R[rd+i] = value
			} else if err := c.store(address+i*4, 4, c.R[rd+i], false); err != nil {
				return err
			}
		}
	default:
		width := 2
		if kind == 2 || kind == 3 && address&1 != 0 {
			width = 1
		}
		value, err := c.load(address, width, false)
		if err != nil {
			return err
		}
		if kind >= 2 {
			if width == 1 {
				value = uint32(int32(int8(value)))
			} else {
				value = uint32(int32(int16(value)))
			}
		}
		c.R[rd] = value
	}
	if writeback || !pre {
		c.R[rn] = base + offset
	}
	return nil
}

func (c *CPU) multiple(pc, op uint32) error {
	rn := op >> 16 & 15
	regs := op & 65535
	n := uint32(bits.OnesCount32(regs))
	if n == 0 || rn == 15 {
		return fmt.Errorf("invalid ARM register list")
	}
	up, pre := op&(1<<23) != 0, op&(1<<24) != 0
	load := op&(1<<20) != 0
	user := op&(1<<22) != 0 && (!load || regs&(1<<15) == 0)
	base := c.R[rn]
	address := base
	updated := base + n*4
	if !up {
		updated = base - n*4
		address = updated
	}
	if up == pre {
		address += 4
	}
	loadedPC := uint32(0)
	for remain := regs; remain != 0; remain &= remain - 1 {
		r := uint32(bits.TrailingZeros32(remain))
		slot := &c.R[r]
		if user && (r >= 13 && r <= 14 && bank(c.CPSR) != 0 || r >= 8 && r <= 12 && bank(c.CPSR) == 1) {
			slot = &c.banked[0][r-8]
		}
		if load {
			value, err := c.load(address, 4, false)
			if err != nil {
				return err
			}
			if r == 15 {
				loadedPC = value
			} else {
				*slot = value
			}
		} else {
			value := *slot
			if r == 15 {
				value = pc + 12
			}
			if err := c.store(address, 4, value, false); err != nil {
				return err
			}
		}
		address += 4
	}
	if op&(1<<21) != 0 && (!load || regs&(1<<rn) == 0) {
		c.R[rn] = updated
	}
	if load && regs&(1<<15) != 0 {
		restore := op&(1<<22) != 0 && bank(c.CPSR) != 0
		if restore {
			c.setStatus(c.saved[bank(c.CPSR)])
		}
		c.branch(loadedPC, !restore)
	}
	return nil
}

func (c *CPU) cp15(op uint32) error {
	crn, crm, op2, rd := op>>16&15, op&15, op>>5&7, op>>12&15
	if op>>21&7 != 0 {
		return fmt.Errorf("unsupported ARM926 CP15 opcode")
	}
	if op&(1<<20) != 0 {
		value := uint32(0)
		switch crn {
		case 0:
			switch op2 {
			case 0:
				value = 0x41069265 // ARM926EJ-S main ID.
			case 1:
				value = 0x01dd20d2 // ARM926 split cache type.
			}
		case 1:
			value = c.control
		case 2:
			value = c.table
		case 3:
			value = c.domains
		case 5:
			value = c.fsr
			if op2 == 1 {
				value = c.ifsr
			}
		case 6:
			value = c.far
		case 7:
			// Test-and-clean reports completion with the Z flag.
			value = flagZ
		case 13:
			value = c.fcse
			if op2 == 1 {
				value = c.contextID
			}
		case 9, 15:
			// Optional cache-lockdown and implementation registers.
		default:
			return fmt.Errorf("unsupported ARM926 CP15 read c%d,c%d,%d", crn, crm, op2)
		}
		if rd == 15 {
			c.CPSR = c.CPSR&0x0fffffff | value&0xf0000000
		} else {
			c.R[rd] = value
		}
		return nil
	}
	value := c.R[rd]
	switch crn {
	case 1:
		c.control = value
	case 2:
		c.table = value & 0xffffc000
	case 3:
		c.domains = value
	case 5:
		if op2 == 1 {
			c.ifsr = value
		} else {
			c.fsr = value
		}
	case 6:
		c.far = value
	case 7:
		if crm == 0 && op2 == 4 || crm == 8 && op2 == 2 {
			c.Waiting = !c.IRQ && !c.FIQ
		}
	case 8, 9, 15:
		// This core does not cache translations or implement cache lockdown.
	case 13:
		if op2 == 1 {
			c.contextID = value
		} else {
			c.fcse = value & 0xfe000000
		}
	default:
		return fmt.Errorf("unsupported ARM926 CP15 write c%d,c%d,%d", crn, crm, op2)
	}
	return nil
}
