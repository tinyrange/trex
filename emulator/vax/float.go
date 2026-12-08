package vax

import (
	"math"
	"math/big"
	"math/bits"
)

// VAX F and D store the sign and exponent in their first little-endian word.
func (m *Machine) floatOperand(w int) (uint32, uint32) {
	return m.readFloat(m.operand(w), w)
}

func (m *Machine) readFloat(o operand, w int) (uint32, uint32) {
	var lo, hi uint32
	if o.kind == 'i' {
		lo = 0x4000 | o.v<<4
	} else if w == 8 {
		lo, hi = m.quad(o)
	} else {
		lo = m.value(o, 4)
	}
	if lo&0x7f80 == 0 {
		if lo&0x8000 != 0 {
			stop("reserved floating operand")
		}
		return 0, 0
	}
	return lo, hi
}
func unpackF(raw uint32) float64 {
	if raw&0x7f80 == 0 {
		if raw&0x8000 != 0 {
			stop("reserved floating operand")
		}
		return 0
	}
	fraction := 0x800000 | bits.RotateLeft32(raw, 16)&0x7fffff
	x := math.Ldexp(float64(fraction), int(raw>>7&255)-152)
	if raw&0x8000 != 0 {
		return -x
	}
	return x
}
func packF(x float64) uint32 {
	if x == 0 {
		return 0
	}
	frac, e := math.Frexp(math.Abs(x))
	significand := uint32(math.Floor(math.Ldexp(frac, 24) + 0.5))
	if significand == 1<<24 {
		e++
		significand >>= 1
	}
	if e <= -128 {
		return 0
	}
	if e > 127 {
		stop("floating overflow")
	}
	raw := bits.RotateLeft32(uint32(e+128)<<23|(significand&0x7fffff), 16)
	if x < 0 {
		raw |= 0x8000
	}
	return raw
}
func (m *Machine) floatFlags(lo uint32) { m.N, m.Z, m.V = lo&0x8000 != 0, lo == 0, false }

func (m *Machine) emodf() {
	a, _ := m.floatOperand(4)
	ext := m.src(1)
	b, _ := m.floatOperand(4)
	idst, fdst := m.operand(4), m.operand(4)
	m.checkDest(idst, 4)
	m.checkDest(fdst, 4)
	// Multiply the two significands exactly, including the low extension byte.
	var product uint64
	var power int
	if a != 0 && b != 0 {
		ma := 0x800000 | bits.RotateLeft32(a, 16)&0x7fffff
		mb := 0x800000 | bits.RotateLeft32(b, 16)&0x7fffff
		product = uint64(ma<<8|ext) * uint64(mb)
		power = int(a>>7&255) + int(b>>7&255) - 312
		// The 780 keeps the high 32 bits of the unnormalized fraction.
		product &^= (1 << 24) - 1
	}
	var integer uint64
	var frac float64
	overflow := false
	if power >= 0 {
		overflow = product != 0 && power+bits.Len64(product) > 32
		integer = product << uint(power)
	} else {
		shift := uint(-power)
		integer = product >> shift
		frac = math.Ldexp(float64(product-(integer<<shift)), power)
	}
	negative := (a^b)&0x8000 != 0
	limit := uint64(math.MaxInt32)
	if negative {
		limit++
		frac = -frac
	}
	overflow = overflow || integer > limit
	ival := uint32(integer)
	if negative {
		ival = -ival
	}
	raw := packF(frac)
	m.put(idst, 4, ival)
	m.put(fdst, 4, raw)
	m.floatFlags(raw)
	m.V = overflow
	m.C = false
}

// polyF evaluates Horner terms with the 780's 31-bit intermediate fractions.
// Truncation happens at the working exponent before renormalization.
func (m *Machine) polyF() {
	arg, _ := m.floatOperand(4)
	x := unpackF(arg)
	degree, table := m.src(2), m.addr(1)
	if degree > 31 {
		stop("invalid POLYF degree %d", degree)
	}
	res := unpackF(m.read(table, 4))
	table += 4
	for i := uint32(0); i < degree; i++ {
		_, ea := math.Frexp(res)
		_, eb := math.Frexp(x)
		product := math.Ldexp(math.Trunc(math.Ldexp(res*x, 31-ea-eb)), ea+eb-31)
		coeff := unpackF(m.read(table, 4))
		table += 4
		_, ep := math.Frexp(product)
		_, ec := math.Frexp(coeff)
		es := max(ep, ec)
		sum := product + coeff
		if product != 0 && coeff != 0 {
			_, actual := math.Frexp(sum)
			es = max(es, actual)
			sum = math.Copysign(math.Ldexp(math.Floor(math.Ldexp(math.Abs(sum), 31-es)), es-31), sum)
		}
		res = unpackF(packF(sum))
	}
	raw := packF(res)
	m.R[0], m.R[1], m.R[2], m.R[3] = raw, 0, 0, table
	m.floatFlags(raw)
	m.C = false
}

// D-floating uses a 56-bit significand, including the hidden leading bit.
func unpackD(lo, hi uint32) *big.Float {
	f := new(big.Float).SetPrec(56).SetMode(big.ToNearestAway)
	exp := lo >> 7 & 255
	if exp == 0 {
		if lo&0x8000 != 0 {
			stop("reserved D-floating operand")
		}
		return f
	}
	f.SetUint64(significandD(lo, hi))
	f.SetMantExp(f, int(exp)-184)
	if lo&0x8000 != 0 {
		f.Neg(f)
	}
	return f
}

func significandD(lo, hi uint32) uint64 {
	return uint64(0x800000|bits.RotateLeft32(lo, 16)&0x7fffff)<<32 | uint64(bits.RotateLeft32(hi, 16))
}

func (m *Machine) emodd() {
	a, aHi := m.floatOperand(8)
	ext := m.src(1)
	b, bHi := m.floatOperand(8)
	idst, fdst := m.operand(4), m.operand(8)
	m.checkDest(idst, 4)
	m.checkDest(fdst, 8)

	var product, integer, fraction big.Int
	power := int(a>>7&255) + int(b>>7&255) - 376
	if a != 0 && b != 0 {
		product.SetUint64(significandD(a, aHi)<<8 | uint64(ext))
		product.Mul(&product, new(big.Int).SetUint64(significandD(b, bHi)))
		// The unnormalized 120-bit product retains the upper 64 bits.
		product.Rsh(&product, 56)
		power += 56
	}
	if power >= 0 {
		integer.Lsh(&product, uint(power))
	} else {
		shift := uint(-power)
		integer.Rsh(&product, shift)
		fraction.Lsh(&integer, shift)
		fraction.Sub(&product, &fraction)
	}
	if (a^b)&0x8000 != 0 {
		integer.Neg(&integer)
		fraction.Neg(&fraction)
	}
	frac := new(big.Float).SetPrec(64).SetInt(&fraction)
	frac.SetMantExp(frac, power)
	lo, hi := packD(frac)
	m.put(idst, 4, lowLongword(&integer))
	m.putQuad(fdst, lo, hi)
	m.floatFlags(lo)
	m.V = !integer.IsInt64() || integer.Int64() < math.MinInt32 || integer.Int64() > math.MaxInt32
	m.C = false
}

func lowLongword(integer *big.Int) uint32 {
	if integer.IsInt64() {
		return uint32(integer.Int64())
	}
	return uint32(new(big.Int).And(integer, big.NewInt(math.MaxUint32)).Uint64())
}

func packD(f *big.Float) (uint32, uint32) {
	mant := new(big.Float).SetPrec(56).SetMode(big.ToNearestAway).Set(f)
	if mant.Sign() == 0 {
		return 0, 0
	}
	exp := mant.MantExp(mant) + 128
	if exp < 1 {
		return 0, 0
	}
	if exp > 255 {
		stop("D-floating overflow")
	}
	mant.Abs(mant)
	mant.SetMantExp(mant, 56)
	frac, _ := mant.Uint64()
	lo := bits.RotateLeft32(uint32(exp)<<23|uint32(frac>>32)&0x7fffff, 16)
	if f.Sign() < 0 {
		lo |= 0x8000
	}
	return lo, bits.RotateLeft32(uint32(frac), 16)
}

func (m *Machine) floating(op uint32) {
	switch {
	case op >= 0x60 && op <= 0x67:
		a, aHi := m.floatOperand(8)
		dst := m.operand(8)
		b, bHi := m.readFloat(dst, 8)
		if op&1 != 0 {
			dst = m.operand(8)
		}
		x, y := unpackD(a, aHi), unpackD(b, bHi)
		switch op & 6 {
		case 0:
			y.Add(y, x)
		case 2:
			y.Sub(y, x)
		case 4:
			y.Mul(y, x)
		case 6:
			if x.Sign() == 0 {
				stop("D-floating division by zero")
			}
			y.Quo(y, x)
		}
		lo, hi := packD(y)
		m.putQuad(dst, lo, hi)
		m.floatFlags(lo)
		m.C = false
	case op == 0x6a: // CVTDL truncates toward zero.
		lo, hi := m.floatOperand(8)
		value, _ := unpackD(lo, hi).Int(nil)
		raw := lowLongword(value)
		m.put(m.operand(4), 4, raw)
		m.nz(raw, 4)
		m.V = !value.IsInt64() || value.Int64() < math.MinInt32 || value.Int64() > math.MaxInt32
		m.C = false
	case op == 0x76: // CVTDF rounds to the F-floating significand.
		lo, hi := m.floatOperand(8)
		rounded := new(big.Float).SetPrec(24).SetMode(big.ToNearestAway).Set(unpackD(lo, hi))
		value, _ := rounded.Float64()
		raw := packF(value)
		m.put(m.operand(4), 4, raw)
		m.floatFlags(raw)
		m.C = false
	case op == 0x71: // CMPD
		a, aHi := m.floatOperand(8)
		b, bHi := m.floatOperand(8)
		compared := unpackD(a, aHi).Cmp(unpackD(b, bHi))
		m.N, m.Z, m.V, m.C = compared < 0, compared == 0, false, false
	case op == 0x56: // CVTFD extends the significand without rounding.
		lo, _ := m.floatOperand(4)
		m.putQuad(m.operand(8), lo, 0)
		m.floatFlags(lo)
		m.C = false
	case op >= 0x6c && op <= 0x6e:
		w := 1 << (op - 0x6c)
		v := int64(signed(m.src(w), w))
		lo, hi := packD(new(big.Float).SetInt64(v))
		m.putQuad(m.operand(8), lo, hi)
		m.floatFlags(lo)
		m.C = false
	case op >= 0x4c && op <= 0x4e: // CVTBF/WF/LF
		w := 1 << (op - 0x4c)
		v := packF(float64(signed(m.src(w), w)))
		m.put(m.operand(4), 4, v)
		m.floatFlags(v)
		m.C = false
	case op >= 0x40 && op <= 0x47:
		a, _ := m.floatOperand(4)
		dst := m.operand(4)
		var b uint32
		if dst.kind == 'i' {
			b = 0x4000 | dst.v<<4
		} else {
			b = m.value(dst, 4)
		}
		if op&1 != 0 {
			dst = m.operand(4)
		}
		x, y := unpackF(a), unpackF(b)
		var value float64
		switch op & 6 {
		case 0:
			value = y + x
		case 2:
			value = y - x
		case 4:
			value = y * x
		case 6:
			if x == 0 {
				stop("floating division by zero")
			}
			value = y / x
		}
		raw := packF(value)
		m.put(dst, 4, raw)
		m.floatFlags(raw)
		m.C = false
	case op == 0x50 || op == 0x70:
		w := 4
		if op == 0x70 {
			w = 8
		}
		lo, hi := m.floatOperand(w)
		dst := m.operand(w)
		if w == 4 {
			m.put(dst, 4, lo)
		} else {
			m.putQuad(dst, lo, hi)
		}
		m.floatFlags(lo)
	}
}
