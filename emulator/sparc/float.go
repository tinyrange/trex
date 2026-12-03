package sparc

import (
	"fmt"
	"math"
	"math/big"
)

// SPARC FPop encodes the operand precision in the low bits of opf.
// Doubles occupy an even/odd register pair, most significant word first.
func (c *CPU) fpValue(reg, precision uint32) float64 {
	if precision == 1 {
		return float64(math.Float32frombits(c.floating[reg]))
	}
	return math.Float64frombits(uint64(c.floating[reg])<<32 | uint64(c.floating[reg+1]))
}
func (c *CPU) putFloat(reg, precision uint32, v float64) {
	if precision == 1 {
		c.floating[reg] = math.Float32bits(float32(v))
		return
	}
	bits := math.Float64bits(v)
	c.floating[reg], c.floating[reg+1] = uint32(bits>>32), uint32(bits)
}
func (c *CPU) fpFlags(flags uint32) error {
	if flags&(c.fsr>>23)&31 != 0 {
		return fmt.Errorf("sparc: enabled IEEE floating-point exception %#x at %#x", flags, c.pc)
	}
	c.fsr = c.fsr&^31 | flags | flags<<5
	return nil
}

// Account for the SPARC rounding direction and accrued IEEE exception flags
// from an exact finite result. big.Rat comparisons avoid double rounding an
// operation whose destination is single precision.
func (c *CPU) roundFloat(prec uint32, exact *big.Rat, approx float64) (float64, uint32) {
	var v float64
	var equal bool
	if prec == 1 {
		var f float32
		f, equal = exact.Float32()
		v = float64(f)
	} else {
		v, equal = exact.Float64()
	}
	if v == 0 {
		v = math.Copysign(v, approx)
	}
	if equal {
		return v, 0
	}
	flags := uint32(1) // inexact
	var cmp int
	if math.IsInf(v, 0) {
		flags |= 8
		if v > 0 {
			cmp = 1
		} else {
			cmp = -1
		}
	} else {
		cmp = new(big.Rat).SetFloat64(v).Cmp(exact)
		minNormal := math.Float64frombits(1 << 52)
		if prec == 1 {
			minNormal = float64(math.Float32frombits(1 << 23))
		}
		if math.Abs(v) < minNormal {
			flags |= 4
		}
	}
	direction := c.fsr >> 30
	if direction == 1 { // toward zero
		direction = 3
		if exact.Sign() < 0 {
			direction = 2
		}
	}
	if direction == 2 && cmp < 0 || direction == 3 && cmp > 0 {
		to := math.Inf(1)
		if direction == 3 {
			to = math.Inf(-1)
		}
		if prec == 1 {
			v = float64(math.Nextafter32(float32(v), float32(to)))
		} else {
			v = math.Nextafter(v, to)
		}
	}
	return v, flags
}
func (c *CPU) floatOp(inst uint32) error {
	op := inst >> 5 & 511
	r1, r2, rd := inst>>14&31, inst&31, inst>>25&31
	switch op {
	case 1, 5, 9: // FMOVs, FNEGs, FABSs
		bits := c.floating[r2]
		if op == 5 {
			bits ^= 1 << 31
		} else if op == 9 {
			bits &^= 1 << 31
		}
		c.floating[rd] = bits
		return nil
	}
	src := op & 3
	dst := src
	switch op {
	case 0xc4, 0xc8: // FiTOs/d
		dst = (op >> 2) & 3
		if dst == 2 && rd&1 != 0 {
			return fmt.Errorf("sparc: odd FP pair at %#x", c.pc)
		}
		integer := int64(int32(c.floating[r2]))
		v, flags := c.roundFloat(dst, big.NewRat(integer, 1), float64(integer))
		if err := c.fpFlags(flags); err != nil {
			return err
		}
		c.putFloat(rd, dst, v)
		return nil
	case 0xc6, 0xc9:
		dst = op >> 2 & 3
	case 0xd1, 0xd2:
		dst = 0
	case 0x51, 0x52, 0x55, 0x56:
		dst = 0
	case 0x41, 0x42, 0x45, 0x46, 0x49, 0x4a, 0x4d, 0x4e:
	default:
		return fmt.Errorf("sparc: unsupported floating-point opcode %#08x at %#x", inst, c.pc)
	}
	binaryOp := op < 0xc0
	if src == 2 && (r2&1 != 0 || binaryOp && r1&1 != 0) || dst == 2 && rd&1 != 0 {
		return fmt.Errorf("sparc: odd FP pair at %#x", c.pc)
	}
	b := c.fpValue(r2, src)
	if op >= 0xd0 { // F(s/d)TOi truncates irrespective of the FSR rounding mode.
		v := math.Trunc(b)
		var flags uint32
		if math.IsNaN(v) || v > math.MaxInt32 || v < math.MinInt32 {
			flags = 16
			v = math.MinInt32
		} else if v != b {
			flags = 1
		}
		if err := c.fpFlags(flags); err != nil {
			return err
		}
		c.floating[rd] = uint32(int32(v))
		return nil
	}
	y := new(big.Rat).SetFloat64(b)
	v := b
	var flags uint32
	exact := y
	if binaryOp {
		a := c.fpValue(r1, src)
		if op >= 0x50 {
			fcc := uint32(0)
			if math.IsNaN(a) || math.IsNaN(b) {
				fcc = 3
				if op&4 != 0 {
					flags = 16
				}
			} else if a < b {
				fcc = 1
			} else if a > b {
				fcc = 2
			}
			if err := c.fpFlags(flags); err != nil {
				return err
			}
			c.fsr = c.fsr&^(3<<10) | fcc<<10
			return nil
		}
		x := new(big.Rat).SetFloat64(a)
		exact = nil
		switch op & 0xfc {
		case 0x40:
			v = a + b
			if x != nil && y != nil {
				exact = x.Add(x, y)
			}
		case 0x44:
			v = a - b
			if x != nil && y != nil {
				exact = x.Sub(x, y)
			}
		case 0x48:
			v = a * b
			if x != nil && y != nil {
				exact = x.Mul(x, y)
			}
		case 0x4c:
			v = a / b
			if x != nil && y != nil && b != 0 {
				exact = x.Quo(x, y)
			} else if x != nil && a != 0 && b == 0 {
				flags = 2
			}
		}
		if math.IsNaN(v) && !math.IsNaN(a) && !math.IsNaN(b) {
			flags = 16
		}
	}
	if exact != nil {
		v, flags = c.roundFloat(dst, exact, v)
	}
	if err := c.fpFlags(flags); err != nil {
		return err
	}
	c.putFloat(rd, dst, v)
	return nil
}
