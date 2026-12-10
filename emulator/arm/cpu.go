// Package arm implements the ARM926EJ-S execution state used by early Goldfish
// machines. The bus supplies physical memory and MMIO.
package arm

import (
	"fmt"
	"math/bits"
)

type Bus interface {
	Read(address uint32, width int) (uint32, error)
	Write(address uint32, width int, value uint32) error
}

const (
	modeUser = 0x10
	modeFIQ  = 0x11
	modeIRQ  = 0x12
	modeSVC  = 0x13
	modeABT  = 0x17
	modeUND  = 0x1b
	modeSys  = 0x1f
	flagT    = 1 << 5
	flagF    = 1 << 6
	flagI    = 1 << 7
	flagQ    = 1 << 27
	flagV    = 1 << 28
	flagC    = 1 << 29
	flagZ    = 1 << 30
	flagN    = 1 << 31
)

type CPU struct {
	Bus       Bus
	R         [16]uint32
	CPSR      uint32
	IRQ, FIQ  bool
	Waiting   bool
	banked    [6][7]uint32
	saved     [6]uint32
	control   uint32
	table     uint32
	domains   uint32
	fcse      uint32
	contextID uint32
	fsr, ifsr uint32
	far       uint32
}

func New(bus Bus, entry uint32) *CPU {
	c := &CPU{Bus: bus, CPSR: modeSVC | flagI | flagF, control: 0x00050078}
	c.R[15] = entry
	return c
}

func bank(mode uint32) int {
	switch mode & 31 {
	case modeFIQ:
		return 1
	case modeIRQ:
		return 2
	case modeSVC:
		return 3
	case modeABT:
		return 4
	case modeUND:
		return 5
	default:
		return 0
	}
}

func validMode(mode uint32) bool {
	switch mode & 31 {
	case modeUser, modeSys, modeFIQ, modeIRQ, modeSVC, modeABT, modeUND:
		return true
	default:
		return false
	}
}

func (c *CPU) setStatus(value uint32) {
	if !validMode(value) {
		value = value&^31 | c.CPSR&31
	}
	old, next := bank(c.CPSR), bank(value)
	if old != next {
		if old == 1 || next == 1 {
			first, second := 0, 0
			if old == 1 {
				first = 1
			}
			if next == 1 {
				second = 1
			}
			copy(c.banked[first][:5], c.R[8:13])
			copy(c.R[8:13], c.banked[second][:5])
		}
		copy(c.banked[old][5:], c.R[13:15])
		copy(c.R[13:15], c.banked[next][5:])
	}
	c.CPSR = value
}

func (c *CPU) exception(mode uint32, vector, lr uint32) {
	old := c.CPSR
	status := old&^(31|flagT) | mode | flagI
	if mode == modeFIQ {
		status |= flagF
	}
	c.setStatus(status)
	c.saved[bank(mode)] = old
	c.R[14] = lr
	if c.control&(1<<13) != 0 {
		vector |= 0xffff0000
	}
	c.R[15] = vector
	c.Waiting = false
}

func (c *CPU) Step() error {
	pc := c.R[15]
	if c.IRQ || c.FIQ {
		c.Waiting = false
	}
	if c.FIQ && c.CPSR&flagF == 0 {
		c.exception(modeFIQ, 0x1c, pc+4)
		return nil
	}
	if c.IRQ && c.CPSR&flagI == 0 {
		c.exception(modeIRQ, 0x18, pc+4)
		return nil
	}
	if c.Waiting {
		return nil
	}
	width := 4
	if c.CPSR&flagT != 0 {
		width = 2
	}
	p, fault := c.translate(pc, false, c.CPSR&31 == modeUser)
	if fault != 0 {
		c.ifsr = fault
		c.exception(modeABT, 0xc, pc+4)
		return nil
	}
	op, err := c.Bus.Read(p, width)
	if err != nil {
		return fmt.Errorf("ARM fetch at %#08x (physical %#08x): %w", pc, p, err)
	}
	c.R[15] += uint32(width)
	if width == 2 {
		err = c.thumb(pc, uint16(op))
	} else if c.condition(op>>28) || op>>28 == 15 {
		err = c.arm(pc, op)
	}
	if err == errDataAbort {
		c.exception(modeABT, 0x10, pc+8)
		return nil
	}
	if err != nil {
		return fmt.Errorf("ARM instruction %#08x at %#08x (CPSR %#08x): %w", op, pc, c.CPSR, err)
	}
	return nil
}

func (c *CPU) condition(cond uint32) bool {
	n, z, carry, v := c.CPSR&flagN != 0, c.CPSR&flagZ != 0, c.CPSR&flagC != 0, c.CPSR&flagV != 0
	var yes bool
	switch cond >> 1 {
	case 0:
		yes = z
	case 1:
		yes = carry
	case 2:
		yes = n
	case 3:
		yes = v
	case 4:
		yes = carry && !z
	case 5:
		yes = n == v
	case 6:
		yes = !z && n == v
	case 7:
		yes = true
	}
	return yes == (cond&1 == 0)
}

func (c *CPU) reg(r, pc uint32) uint32 {
	if r == 15 {
		return pc + 8
	}
	return c.R[r]
}

func (c *CPU) branch(addr uint32, exchange bool) {
	if exchange {
		c.CPSR &^= flagT
		c.CPSR |= (addr & 1) << 5
	}
	if c.CPSR&flagT != 0 {
		c.R[15] = addr &^ 1
	} else {
		c.R[15] = addr &^ 3
	}
}

func (c *CPU) nz(value uint32) {
	c.CPSR = c.CPSR&^(flagN|flagZ) | value&flagN
	if value == 0 {
		c.CPSR |= flagZ
	}
}

func (c *CPU) setCarry(carry uint32) {
	c.CPSR = c.CPSR&^flagC | carry<<29
}

func (c *CPU) carry() uint32 { return c.CPSR >> 29 & 1 }

func (c *CPU) add(x, y, carry uint32, flags bool) uint32 {
	r, out := bits.Add32(x, y, carry)
	if flags {
		c.nz(r)
		c.setCarry(out)
		c.CPSR &^= flagV
		if (x^r)&(y^r)&flagN != 0 {
			c.CPSR |= flagV
		}
	}
	return r
}

func shift(value, mode, amount, carry uint32, register bool) (uint32, uint32) {
	if amount == 0 {
		if register || mode == 0 {
			return value, carry
		}
		if mode == 3 {
			return carry<<31 | value>>1, value & 1
		}
		amount = 32
	}
	switch mode {
	case 0: // LSL
		if amount > 32 {
			return 0, 0
		}
		return value << amount, (value >> (32 - amount)) & 1
	case 1: // LSR
		if amount > 32 {
			return 0, 0
		}
		return value >> amount, (value >> (amount - 1)) & 1
	case 2: // ASR
		amount = min(amount, 32)
		return uint32(int32(value) >> amount), (value >> (amount - 1)) & 1
	default:
		r := bits.RotateLeft32(value, -int(amount))
		return r, r >> 31
	}
}
