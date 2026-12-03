package power

import (
	"math"
	"math/big"
)

// arithmetic601 rounds binary64 arithmetic under the guest's FPSCR. AIX
// uses a large bias and directed rounding to convert decimal digits.
func (c *CPU) arithmetic601(w, op uint32, a, b, addend float64) {
	product := op == 25 || op >= 28
	divide := op == 18
	fused := op >= 28
	if op == 20 {
		b = -b
	}
	if op == 28 || op == 30 {
		addend = -addend
	}
	var result float64
	switch {
	case fused:
		result = math.FMA(a, b, addend)
	case product:
		result = a * b
	case divide:
		result = a / b
	default:
		result = a + b
	}
	var flags uint64
	isInf := func(x float64) bool { return math.IsInf(x, 0) }
	c.FPSCR &^= fpsFI | fpsFR
	switch {
	case math.IsNaN(a) || math.IsNaN(b) || fused && math.IsNaN(addend):
		for _, x := range []float64{a, b, addend} {
			if math.IsNaN(x) && math.Float64bits(x)&(1<<51) == 0 {
				flags |= fpsVXSNAN
			}
		}
	case divide && isInf(a) && isInf(b):
		flags = 1 << 22 // VXIDI
	case divide && a == 0 && b == 0:
		flags = 1 << 21 // VXZDZ
	case product && (a == 0 && isInf(b) || b == 0 && isInf(a)):
		flags = 1 << 20 // VXIMZ
	case divide && b == 0 && !isInf(a):
		flags = 1 << 26
	case math.IsNaN(result):
		flags = 1 << 23 // VXISI
	case !isInf(a) && !isInf(b) && !isInf(addend):
		exact := new(big.Rat).SetFloat64(a)
		operand := new(big.Rat).SetFloat64(b)
		switch {
		case divide:
			exact.Quo(exact, operand)
		case product:
			exact.Mul(exact, operand)
			if fused {
				exact.Add(exact, new(big.Rat).SetFloat64(addend))
			}
		default:
			exact.Add(exact, operand)
		}
		cmp := 0
		if isInf(result) {
			cmp = 1
			if result < 0 {
				cmp = -1
			}
		} else {
			cmp = new(big.Rat).SetFloat64(result).Cmp(exact)
		}
		if cmp != 0 {
			flags = fpsXX
			overflow := isInf(result)
			switch c.FPSCR & 3 {
			case 1:
				if cmp*exact.Sign() > 0 {
					result = math.Nextafter(result, 0)
				}
			case 2:
				if cmp < 0 {
					result = math.Nextafter(result, math.Inf(1))
				}
			case 3:
				if cmp > 0 {
					result = math.Nextafter(result, math.Inf(-1))
				}
			}
			if overflow || isInf(result) {
				flags |= fpsOX
			}
			if math.Abs(result) < 0x1p-1022 {
				flags |= fpsUX
			}
			c.FPSCR |= fpsFI
			if isInf(result) || new(big.Rat).SetFloat64(result).Cmp(exact)*exact.Sign() > 0 {
				c.FPSCR |= fpsFR
			}
		}
	}
	c.fpException(flags)
	invalidEnabled := flags&0x01f80700 != 0 && c.FPSCR&fpsVE != 0
	zeroDivideEnabled := flags&(1<<26) != 0 && c.FPSCR&(1<<4) != 0
	if !invalidEnabled && !zeroDivideEnabled {
		if op == 30 || op == 31 {
			result = -result
		}
		class := uint64(4)
		switch {
		case math.IsNaN(result):
			class = 0x11
		case math.IsInf(result, 1):
			class = 5
		case math.IsInf(result, -1):
			class = 9
		case result == 0:
			class = 2
			if math.Signbit(result) {
				class = 0x12
			}
		default:
			if result < 0 {
				class = 8
			}
			if math.Abs(result) < 0x1p-1022 {
				class |= 16
			}
		}
		c.FPR[w>>21&31] = math.Float64bits(result)
		c.FPSCR = c.FPSCR&^fpsFPRF | class<<12
	}
	enabled := invalidEnabled || zeroDivideEnabled || flags&fpsOX != 0 && c.FPSCR&fpsOE != 0 || flags&fpsUX != 0 && c.FPSCR&fpsUE != 0 || flags&fpsXX != 0 && c.FPSCR&fpsXE != 0
	c.fpCheckEnabled(w, enabled)
}
