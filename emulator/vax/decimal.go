package vax

import (
	"math/big"
	"strconv"
	"strings"
)

// cvtlp converts a signed longword into a right-aligned packed decimal.
func (m *Machine) cvtlp() {
	value := int64(int32(m.src(4)))
	digits, destination := m.src(2), m.addr(1)
	magnitude := value
	if value < 0 {
		magnitude = -value
	}
	m.writePacked(destination, digits, strconv.FormatInt(magnitude, 10), value < 0)
	m.R[0], m.R[1], m.R[2], m.R[3] = 0, 0, 0, destination
}

func (m *Machine) writePacked(destination, digits uint32, magnitude string, negative bool) {
	if digits > 31 {
		stop("invalid packed decimal length %d", digits)
	}
	magnitude = strings.TrimLeft(magnitude, "0")
	overflow := len(magnitude) > int(digits)
	if overflow {
		magnitude = magnitude[len(magnitude)-int(digits):]
	}
	out := make([]byte, digits/2+1)
	stored := false
	for i := range len(magnitude) {
		digit := magnitude[len(magnitude)-1-i] - '0'
		pos := len(out)*2 - 2 - i
		out[pos/2] |= digit << (4 * (1 - pos%2))
		stored = stored || digit != 0
	}
	out[len(out)-1] |= 12
	if negative && (stored || overflow) {
		out[len(out)-1] |= 1
	}
	m.storeBytes(destination, out)
	m.N, m.Z, m.V, m.C = negative && stored, !stored, overflow, false
}

func (m *Machine) ashp() {
	shift, count, source := int(int8(m.src(1))), m.src(2), m.addr(1)
	round, digits, destination := m.src(1), m.src(2), m.addr(1)
	if round > 9 {
		stop("invalid ASHP rounding digit %d", round)
	}
	magnitude, negative := m.packed(count, source)
	if shift > 0 && magnitude != "" {
		magnitude += strings.Repeat("0", shift)
	} else if shift < 0 {
		kept := len(magnitude) + shift
		if kept < 0 {
			magnitude = ""
		} else {
			up := uint32(magnitude[kept]-'0')+round >= 10
			magnitude = magnitude[:kept]
			if up {
				var value big.Int
				if kept != 0 {
					value.SetString(magnitude, 10)
				}
				magnitude = value.Add(&value, big.NewInt(1)).String()
			}
		}
	}
	m.writePacked(destination, digits, magnitude, negative)
	m.R[0], m.R[1], m.R[2], m.R[3] = 0, source, 0, destination
}

func (m *Machine) packedInteger(digits, address uint32) *big.Int {
	magnitude, negative := m.packed(digits, address)
	value := new(big.Int)
	if magnitude != "" {
		value.SetString(magnitude, 10)
	}
	if negative {
		value.Neg(value)
	}
	return value
}

func (m *Machine) addp4() {
	n1, a1, n2, a2 := m.src(2), m.addr(1), m.src(2), m.addr(1)
	first, second := m.packedInteger(n1, a1), m.packedInteger(n2, a2)
	second.Add(first, second)
	negative := second.Sign() < 0
	m.writePacked(a2, n2, second.Abs(second).String(), negative)
	m.R[0], m.R[1], m.R[2], m.R[3] = 0, a1, 0, a2
}

func (m *Machine) divp() {
	n1, a1, n2, a2, n3, a3 := m.src(2), m.addr(1), m.src(2), m.addr(1), m.src(2), m.addr(1)
	first, neg1 := m.packed(n1, a1)
	second, neg2 := m.packed(n2, a2)
	if n3 > 31 {
		stop("invalid packed quotient length")
	}
	if first == "" {
		stop("decimal division by zero")
	}
	var divisor, dividend big.Int
	divisor.SetString(first, 10)
	if second != "" {
		dividend.SetString(second, 10)
	}
	digits := dividend.Quo(&dividend, &divisor).String()
	out := make([]byte, n3/2+1)
	clear(out)
	idx := len(digits)
	nonzero := false
	for i := uint32(0); i < n3 && idx > 0; i++ {
		idx--
		d := digits[idx] - '0'
		nonzero = nonzero || d != 0
		pos := uint32(len(out))*2 - 2 - i
		out[pos/2] |= d << (4 * (1 - pos%2))
	}
	neg := neg1 != neg2 && nonzero
	sign := byte(12)
	if neg {
		sign = 13
	}
	out[len(out)-1] |= sign
	m.storeBytes(a3, out)
	m.N, m.Z, m.V, m.C = neg, !nonzero, idx > 0 && digits != "0", false
	m.R[0], m.R[1], m.R[2], m.R[3], m.R[4], m.R[5] = 0, a1, 0, a2, 0, a3
}

// edit converts packed digits to a character field with leading-zero suppression.
func (m *Machine) edit() {
	n, src, p, dst := m.src(2), m.addr(1), m.addr(1), m.addr(1)
	digits, neg := m.packed(n, src)
	pos := 0
	out := make([]byte, 0, n+1)
	sign := byte(' ')
	if neg {
		sign = '-'
	}
	significant := false
	for {
		op := m.read(p, 1)
		if op == 0 {
			if pos != int(n) {
				stop("unconsumed EDITPC digits")
			}
			break
		}
		if op == 1 { // END_FLOAT
			if !significant {
				out = append(out, sign)
				significant = true
			}
			p++
			continue
		}
		if op == 3 { // SET_SIGNIF includes leading zeroes in subsequent fields.
			significant = true
			p++
			continue
		}
		group := op >> 4
		if (group != 9 && group != 10) || op&15 == 0 {
			stop("unsupported EDITPC pattern %#x", op)
		}
		for i := uint32(0); i < op&15; i++ {
			if pos >= int(n) {
				stop("EDITPC digit overrun")
			}
			idx := pos - int(n) + len(digits)
			b := byte('0')
			if idx >= 0 {
				b = digits[idx]
			}
			if !significant && b != '0' {
				if group == 10 { // FLOAT
					out = append(out, sign)
				}
				significant = true
			}
			if !significant {
				b = ' '
			}
			out = append(out, b)
			pos++
		}
		p++
	}
	if len(out) > 0 {
		m.storeBytes(dst, out)
	}
	m.R[0], m.R[1], m.R[2], m.R[3], m.R[4], m.R[5] = n, src, 0, p, 0, dst+uint32(len(out))
	m.N, m.Z, m.V, m.C = neg, digits == "", false, significant
}
