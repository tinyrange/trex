package m68k

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"math/bits"

	"github.com/tinyrange/trex/emulator/cpu"
)

func (c *CPU) fpuArithmetic(m cpu.Memory, op uint16, ext uint32, next *uint32, extension func(int) (uint32, error)) error {
	operation, register := ext&0x7f, ext>>7&7
	switch operation {
	case 0, 1, 3, 0x20, 0x22, 0x23, 0x28, 0x38:
	default:
		return fmt.Errorf("m68881: unsupported extension %#04x to %#04x at %#x", ext, op, c.pc)
	}
	format := ext >> 10 & 7
	var value [12]byte
	switch {
	case ext>>13 == 0 && op&0x3f == 0:
		value = c.fpu.data[format]
	case ext>>13 == 2 && (format == 0 || format == 4 || format == 6):
		size := [...]int{4, 0, 0, 0, 2, 0, 1}[format]
		v, err := c.sourceOperand(m, &c.a, op>>3&7, op&7, size, next, extension)
		if err != nil {
			return err
		}
		shift := 8 * (4 - size)
		value = floatExtended(new(big.Float).SetInt64(int64(int32(v<<shift) >> shift)))
	case ext>>13 == 2 && format == 1: // Single-precision source.
		v, err := c.sourceOperand(m, &c.a, op>>3&7, op&7, 4, next, extension)
		if err != nil {
			return err
		}
		value = singleToExtended(v)
	case ext>>13 == 2 && format == 5 && op>>3&7 >= 2: // Double-precision source.
		if op&0x3f == 0x3c {
			for offset := 0; offset < 8; offset += 4 {
				word, err := extension(4)
				if err != nil {
					return err
				}
				binary.BigEndian.PutUint32(value[offset:], word)
			}
		} else if err := c.fpuMemoryTransfer(m, op>>3&7, op&7, next, extension, value[:8], false); err != nil {
			return err
		}
		value = ieeeToExtended(binary.BigEndian.Uint64(value[:]), 11, 52)
	case ext>>13 == 2 && format == 2 && op>>3&7 >= 2:
		if op&0x3f == 0x3c {
			for offset := 0; offset < len(value); offset += 4 {
				word, err := extension(4)
				if err != nil {
					return err
				}
				binary.BigEndian.PutUint32(value[offset:], word)
			}
		} else if err := c.fpuMemoryTransfer(m, op>>3&7, op&7, next, extension, value[:], false); err != nil {
			return err
		}
	default:
		return fmt.Errorf("m68881: unsupported operand format %#04x to %#04x at %#x", ext, op, c.pc)
	}
	if operation == 0 {
		c.fpuLoadExtended(register, value)
		return nil
	}
	if operation == 1 || operation == 3 { // FINT, FINTRZ
		number := extendedFloat(value)
		if number == nil || number.IsInf() {
			c.fpuLoadExtended(register, value)
			return nil
		}
		round := c.fpu.control[0] >> 4 & 3
		if operation == 3 {
			round = 1
		}
		integer, exact := roundedInteger(number, round)
		rounded := new(big.Float).SetInt(integer)
		if integer.Sign() == 0 && number.Signbit() {
			rounded.Neg(rounded)
		}
		c.fpuLoadExtended(register, floatExtended(rounded))
		if !exact {
			c.fpu.control[1] |= 0x208
		}
		return nil
	}
	left, right := extendedFloat(c.fpu.data[register]), extendedFloat(value)
	if operation == 0x38 {
		cc := uint32(1 << 24) // unordered
		if left != nil && right != nil {
			cc = 0
			switch left.Cmp(right) {
			case -1:
				cc = 1 << 27
			case 0:
				cc = 1 << 26
			}
		}
		c.fpu.control[1] = c.fpu.control[1]&^0x0f00ff00 | cc
		c.fpu.control[2] = c.pc
		c.fpu.initialized = true
		return nil
	}
	if operation == 0x28 && right != nil {
		right.Neg(right)
	}
	if left == nil || right == nil || invalidFPUArithmetic(operation, left, right) {
		// A quiet NaN for invalid infinity arithmetic, or the original NaN
		// operand with its quiet bit set.
		switch {
		case left == nil:
			value = c.fpu.data[register]
		case right != nil:
			value = [12]byte{0x7f, 0xff, 0, 0, 0x40}
		}
		value[4] |= 0x40
		c.fpuLoadExtended(register, value)
		if left != nil && right != nil {
			c.fpu.control[1] |= 0x2080 // Operand error and accrued invalid operation.
		}
		return nil
	}
	mode := [...]big.RoundingMode{big.ToNearestEven, big.ToZero, big.ToNegativeInf, big.ToPositiveInf}[c.fpu.control[0]>>4&3]
	precision := [...]uint{64, 24, 53, 64}[c.fpu.control[0]>>6&3]
	result := new(big.Float).SetPrec(precision).SetMode(mode)
	switch operation {
	case 0x20:
		result.Quo(left, right)
	case 0x23:
		result.Mul(left, right)
	default:
		result.Add(left, right)
	}
	c.fpuLoadExtended(register, floatExtended(result))
	if result.Acc() != big.Exact {
		c.fpu.control[1] |= 0x208 // INEX2 and accrued inexact
	}
	if operation == 0x20 && right.Sign() == 0 && !left.IsInf() {
		c.fpu.control[1] |= 0x410 // Divide by zero and accrued divide by zero.
	}
	return nil
}

func invalidFPUArithmetic(op uint32, left, right *big.Float) bool {
	switch op {
	case 0x20:
		return left.IsInf() && right.IsInf() || left.Sign() == 0 && right.Sign() == 0
	case 0x23:
		return left.IsInf() && right.Sign() == 0 || right.IsInf() && left.Sign() == 0
	default:
		return left.IsInf() && right.IsInf() && left.Signbit() != right.Signbit()
	}
}

func singleToExtended(value uint32) [12]byte {
	return ieeeToExtended(uint64(value), 8, 23)
}

func ieeeToExtended(value uint64, exponentBits, fractionBits int) [12]byte {
	var out [12]byte
	exponentMask := 1<<exponentBits - 1
	bias := exponentMask >> 1
	exponent := int(value>>fractionBits) & exponentMask
	integerBit := uint64(1) << fractionBits
	mantissa := value & (integerBit - 1)
	switch {
	case exponent == exponentMask:
		exponent = 0x7fff
		mantissa = (mantissa | integerBit) << (63 - fractionBits)
	case exponent != 0:
		exponent += 16383 - bias
		mantissa = (mantissa | integerBit) << (63 - fractionBits)
	case mantissa != 0:
		length := bits.Len64(mantissa)
		exponent = 16384 - bias - (fractionBits + 1 - length)
		mantissa <<= 64 - length
	}
	sign := value >> (exponentBits + fractionBits)
	binary.BigEndian.PutUint16(out[:], uint16(exponent)|uint16(sign)<<15)
	binary.BigEndian.PutUint64(out[4:], mantissa)
	return out
}

func (c *CPU) fpuStore(m cpu.Memory, mode, reg uint16, next *uint32, extension func(int) (uint32, error), raw [12]byte, format uint32) error {
	if mode == 1 || mode == 7 && reg > 1 || mode == 0 && (format == 2 || format == 5) {
		return fmt.Errorf("m68881: invalid FMOVE destination mode %d at %#x", mode, c.pc)
	}
	var data []byte
	var flags uint32
	switch format {
	case 0, 4, 6:
		size := [...]int{4, 0, 0, 0, 2, 0, 1}[format]
		value, exceptions := extendedToInteger(raw, size, c.fpu.control[0]>>4&3)
		flags = exceptions
		data = binary.BigEndian.AppendUint32(nil, value)[4-size:]
	case 2:
		raw[2], raw[3] = 0, 0
		data = raw[:]
	case 1, 5:
		single := format == 1
		value, exceptions := extendedToIEEE(raw, single, c.fpu.control[0]>>4&3)
		flags = exceptions
		if single {
			data = binary.BigEndian.AppendUint32(nil, uint32(value))
		} else {
			data = binary.BigEndian.AppendUint64(nil, value)
		}
	default:
		return fmt.Errorf("m68881: unsupported FMOVE destination format %d at %#x", format, c.pc)
	}
	if mode == 0 {
		var word [4]byte
		copy(word[4-len(data):], data)
		mask := uint32(0xffffffff) >> (8 * (4 - len(data)))
		c.d[reg] = c.d[reg]&^mask | binary.BigEndian.Uint32(word[:])
	} else if err := c.fpuMemoryTransfer(m, mode, reg, next, extension, data, true); err != nil {
		return err
	}
	c.fpu.control[1] = c.fpu.control[1]&^0xff00 | flags
	c.fpu.control[2] = c.pc
	c.fpu.initialized = true
	return nil
}

func roundedInteger(value *big.Float, mode uint32) (*big.Int, bool) {
	integer, accuracy := value.Int(nil)
	if accuracy == big.Exact {
		return integer, true
	}
	sign := value.Sign()
	step := mode == 2 && sign < 0 || mode == 3 && sign > 0
	if mode == 0 {
		remainder := new(big.Float).Sub(value, new(big.Float).SetInt(integer))
		half := remainder.Abs(remainder).Cmp(big.NewFloat(0.5))
		step = half > 0 || half == 0 && integer.Bit(0) != 0
	}
	if step {
		integer.Add(integer, big.NewInt(int64(sign)))
	}
	return integer, false
}

func extendedToInteger(raw [12]byte, size int, mode uint32) (uint32, uint32) {
	limit := int64(1) << (size*8 - 1)
	overflowValue := limit - 1
	if raw[0]&0x80 != 0 {
		overflowValue = -limit
	}
	value := extendedFloat(raw)
	if value == nil || value.IsInf() {
		return uint32(overflowValue), 0x2080
	}
	integer, exact := roundedInteger(value, mode)
	if !integer.IsInt64() || integer.Int64() < -limit || integer.Int64() >= limit {
		return uint32(overflowValue), 0x2080
	}
	var flags uint32
	if !exact {
		flags = 0x208
	}
	return uint32(integer.Int64()), flags
}

func extendedToIEEE(raw [12]byte, single bool, round uint32) (uint64, uint32) {
	value := extendedFloat(raw)
	if value == nil {
		mantissa := binary.BigEndian.Uint64(raw[4:])
		var flags uint32
		if mantissa&(1<<62) == 0 {
			flags = 0x4080 // Signaling NaN and accrued invalid operation.
		}
		if single {
			return uint64(raw[0]&0x80)<<24 | 0x7fc00000 | mantissa>>40&0x3fffff, flags
		}
		return uint64(raw[0]&0x80)<<56 | 0x7ff8000000000000 | mantissa>>11&0x7ffffffffffff, flags
	}
	var rounded float64
	var acc big.Accuracy
	if single {
		v, accuracy := value.Float32()
		rounded, acc = float64(v), accuracy
	} else {
		rounded, acc = value.Float64()
	}
	var flags uint32
	if acc != big.Exact {
		flags = 0x208
		if math.IsInf(rounded, 0) {
			flags |= 0x1040
		}
		direction := float64(0)
		if round == 0 {
			direction = rounded
		} else if round == 2 {
			direction = math.Inf(-1)
		} else if round == 3 {
			direction = math.Inf(1)
		}
		if acc == big.Above && direction < rounded || acc == big.Below && direction > rounded {
			if single {
				rounded = float64(math.Nextafter32(float32(rounded), float32(direction)))
			} else {
				rounded = math.Nextafter(rounded, direction)
			}
		}
		minimum := math.Float64frombits(1 << 52)
		if single {
			minimum = float64(math.Float32frombits(1 << 23))
		}
		if math.Abs(rounded) < minimum {
			flags |= 0x820
		}
	}
	if single {
		return uint64(math.Float32bits(float32(rounded))), flags
	}
	return math.Float64bits(rounded), flags
}

// extendedFloat decodes the explicit integer bit, including unnormalized
// values generated by classic Macintosh integer conversion routines.
// A nil result represents a NaN and its payload is retained separately.
func extendedFloat(raw [12]byte) *big.Float {
	word := binary.BigEndian.Uint16(raw[:])
	exponent := int(word & 0x7fff)
	mantissa := binary.BigEndian.Uint64(raw[4:])
	out := new(big.Float).SetPrec(64)
	switch {
	case exponent == 0x7fff:
		if mantissa&0x7fffffffffffffff != 0 {
			return nil
		}
		return out.SetInf(word&0x8000 != 0)
	default:
		out.SetUint64(mantissa)
		out.SetMantExp(out, max(1, exponent)-16383-63)
		if word&0x8000 != 0 {
			out.Neg(out)
		}
		return out
	}
}

func floatExtended(value *big.Float) [12]byte {
	var out [12]byte
	var exponent uint16
	var mantissa uint64
	if value.Signbit() {
		exponent = 0x8000
	}
	if value.Sign() != 0 {
		fraction := new(big.Float).SetPrec(64)
		exp := value.MantExp(fraction) + 16382
		switch {
		case value.IsInf() || exp >= 0x7fff:
			exponent |= 0x7fff
			mantissa = 1 << 63
		default:
			fraction.Abs(fraction)
			fraction.SetMantExp(fraction, 64+min(0, exp-1))
			mantissa, _ = fraction.Uint64()
			exponent |= uint16(max(0, exp))
		}
	}
	binary.BigEndian.PutUint16(out[:], exponent)
	binary.BigEndian.PutUint64(out[4:], mantissa)
	return out
}

func (c *CPU) fpuBranch(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	base := *next
	size := 2
	if op&0x40 != 0 {
		size = 4
	}
	offset, err := extension(size)
	if err != nil {
		return err
	}
	if size == 2 {
		offset = uint32(int16(offset))
	}
	cc := c.fpu.control[1] >> 24
	nan, zero, negative := cc&1 != 0, cc&4 != 0, cc&8 != 0
	less, equal, greater := !nan && negative && !zero, !nan && zero, !nan && !negative && !zero
	if op&0x10 != 0 && nan {
		c.fpu.control[1] |= 0x8000 // BSUN
		if c.fpu.control[0]&0x8000 != 0 {
			if err := c.shortException(m, 48, c.pc, 0); err != nil {
				return err
			}
			*next = c.pc
			return nil
		}
	}
	taken := [...]bool{false, equal, greater, greater || equal, less, less || equal, less || greater, !nan,
		nan, nan || equal, nan || greater, nan || greater || equal, nan || less, nan || less || equal, !equal, true}
	if taken[op&15] {
		*next = base + offset
	}
	c.fpu.initialized = true
	return nil
}
