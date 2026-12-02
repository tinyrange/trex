package vax

import "math/big"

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

// edit processes the MOVE and END operators of a packed editing pattern.
func (m *Machine) edit() {
	n, src, p, dst := m.src(2), m.addr(1), m.addr(1), m.addr(1)
	digits, neg := m.packed(n, src)
	pos := 0
	out := make([]byte, 0, n)
	significant := false
	for {
		op := m.read(p, 1)
		if op == 0 {
			if pos != int(n) {
				stop("unconsumed EDITPC digits")
			}
			break
		}
		if op>>4 != 9 || op&15 == 0 {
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
			significant = significant || b != '0'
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
	m.N, m.Z, m.V, m.C = neg, !significant, false, significant
}
