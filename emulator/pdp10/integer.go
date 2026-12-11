package pdp10

import (
	"math/big"
	"math/bits"
)

func magnitude(value int64) uint64 {
	if value < 0 {
		return uint64(-value)
	}
	return uint64(value)
}

func multiply(a, b int64) (high, low uint64, overflow bool) {
	wide, narrow := bits.Mul64(magnitude(a), magnitude(b))
	high = (wide<<29 | narrow>>35) & wordMask
	low = narrow & (signBit - 1)
	if (a < 0) != (b < 0) {
		low = -low & (signBit - 1)
		high = ^high & wordMask
		if low == 0 {
			high = (high + 1) & wordMask
		}
	}
	if high&signBit != 0 {
		low |= signBit
	}
	return high, low, a == -signBit && b == -signBit
}

func dividePair(high, low uint64, divisor int64) (int64, int64, bool) {
	if divisor == 0 {
		return 0, 0, false
	}
	numerator := new(big.Int).Lsh(big.NewInt(signed(high)), 35)
	numerator.Add(numerator, new(big.Int).SetUint64(low&(signBit-1)))
	var quotient, remainder big.Int
	quotient.QuoRem(numerator, big.NewInt(divisor), &remainder)
	if !quotient.IsInt64() || quotient.Int64() < -signBit || quotient.Int64() >= signBit {
		return 0, 0, false
	}
	return quotient.Int64(), remainder.Int64(), true
}

func shiftArithmeticPair(high, low uint64, count int) (uint64, uint64, bool) {
	if count == 0 {
		return high, low, false
	}
	number := new(big.Int).Lsh(big.NewInt(signed(high)), 35)
	number.Add(number, new(big.Int).SetUint64(low&(signBit-1)))
	if count < 0 {
		number.Rsh(number, uint(-count))
	} else {
		number.Lsh(number, uint(count))
	}
	negative := high&signBit != 0
	var magnitudeBits big.Int
	magnitudeBits.Set(number)
	if negative {
		magnitudeBits.Not(&magnitudeBits)
	}
	overflow := magnitudeBits.BitLen() > 70
	mask := new(big.Int).Lsh(big.NewInt(1), 70)
	mask.Sub(mask, big.NewInt(1))
	number.And(number, mask)
	newLow := number.Uint64() & (signBit - 1)
	newHigh := number.Rsh(number, 35).Uint64()
	if negative {
		newHigh |= signBit
		newLow |= signBit
	}
	return newHigh, newLow, overflow
}

func joinWords(words ...uint64) *big.Int {
	value := big.NewInt(signed(words[0]))
	for _, word := range words[1:] {
		value.Lsh(value, 35)
		value.Add(value, new(big.Int).SetUint64(word&(signBit-1)))
	}
	return value
}

func splitPair(number *big.Int) (uint64, uint64) {
	low := new(big.Int).And(number, big.NewInt(signBit-1)).Uint64()
	high := uint64(new(big.Int).Rsh(number, 35).Int64()) & wordMask
	if high&signBit != 0 {
		low |= signBit
	}
	return high, low
}

func (m *machine) divideDouble(ac, address uint64) {
	next := (ac + 1) & 15
	third := (ac + 2) & 15
	fourth := (ac + 3) & 15
	numerator := joinWords(m.ac[ac], m.ac[next], m.ac[third], m.ac[fourth])
	divisor := joinWords(m.readOperand(address), m.readOperand(address+1))
	var quotient, remainder big.Int
	if divisor.Sign() == 0 {
		m.flags |= arithmeticOverflow | arithmeticTrap | divideCheck
		return
	}
	quotient.QuoRem(numerator, divisor, &remainder)
	if quotient.BitLen() > 70 {
		m.flags |= arithmeticOverflow | arithmeticTrap | divideCheck
		return
	}
	m.ac[ac], m.ac[next] = splitPair(&quotient)
	m.ac[third], m.ac[fourth] = splitPair(&remainder)
}
