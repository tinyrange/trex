package vax

func (m *Machine) binaryOp(op uint32) {
	w := 1 << ((op - 0x80) / 32)
	a := m.src(w)
	second := m.operand(w)
	b := m.value(second, w)
	dst := second
	if op&1 != 0 {
		dst = m.operand(w)
	}
	var v uint32
	switch op & 14 {
	case 0:
		v = b + a
	case 2:
		v = b - a
	case 4:
		v = uint32(int64(signed(a, w)) * int64(signed(b, w)))
	case 6:
		if a == 0 {
			stop("integer divide by zero")
		}
		v = uint32(int64(signed(b, w)) / int64(signed(a, w)))
	case 8:
		v = b | a
	case 10:
		v = b &^ a
	case 12:
		v = b ^ a
	default:
		stop("unimplemented opcode %#02x", op)
	}
	m.put(dst, w, v)
	m.nz(v, w)
	sign := uint32(1) << uint(8*w-1)
	switch op & 14 {
	case 0:
		m.C = uint64(b)+uint64(a) > uint64(mask(w))
		m.V = (^(b ^ a) & (b ^ v) & sign) != 0
	case 4:
		m.C = false
		m.V = int64(signed(v, w)) != int64(signed(a, w))*int64(signed(b, w))
	case 6:
		m.C = false
		m.V = int64(signed(v, w)) != int64(signed(b, w))/int64(signed(a, w))
	case 2:
		m.C = b < a
		m.V = ((b ^ a) & (b ^ v) & sign) != 0
	}
}
func (m *Machine) branchBit(op uint32) {
	pos := int32(m.src(4))
	o := m.operand(1)
	var bit uint32
	switch o.kind {
	case 'm':
		o.v += uint32(pos >> 3)
		bit = 1 << uint(pos&7)
	case 'r', 'i':
		if uint32(pos) > 31 {
			stop("invalid register bit position")
		}
		bit = 1 << uint(pos)
	}
	w := 1
	if o.kind == 'r' {
		w = 4
	}
	old := m.value(o, w)
	taken := (old&bit != 0) == (op%2 == 0)
	disp := signed(m.fetch(1), 1)
	switch op {
	case 0xe2, 0xe3, 0xe6:
		m.put(o, w, old|bit)
	case 0xe4, 0xe5, 0xe7:
		m.put(o, w, old&^bit)
	}
	if taken {
		m.R[pc] += uint32(disp)
	}
}

// field reads the VAX variable bit-field operand at a signed bit offset.
func (m *Machine) field(pos int32, size uint32, o operand) uint32 {
	if size > 32 {
		stop("invalid bit field width %d", size)
	}
	if size == 0 {
		return 0
	}
	var pair uint64
	var shift uint32
	if o.kind == 'm' {
		a := o.v + uint32(pos>>3)
		shift = uint32(pos) & 7
		for i := uint32(0); i < (shift+size+7)/8; i++ {
			pair |= uint64(m.read(a+i, 1)) << (8 * i)
		}
	} else {
		if uint32(pos) > 31 {
			stop("invalid register field position %d", pos)
		}
		shift = uint32(pos)
		pair = uint64(m.value(o, 4))
		if shift+size > 32 {
			if o.kind != 'r' || o.v >= 14 {
				stop("invalid bit field register pair")
			}
			pair |= uint64(m.R[o.v+1]) << 32
		}
	}
	return uint32(pair>>shift) & (^uint32(0) >> (32 - size))
}

func (m *Machine) insert() {
	v, pos, size := m.src(4), int32(m.src(4)), m.src(1)
	o := m.operand(1)
	if size > 32 {
		stop("invalid insert width %d", size)
	}
	if size == 0 {
		return
	}
	var x uint64
	var shift uint32
	var dst []byte
	if o.kind == 'r' {
		if uint32(pos) > 31 || uint32(pos)+size > 32 && o.v >= 14 {
			stop("invalid register bit field")
		}
		shift = uint32(pos)
		x = uint64(m.R[o.v])
		if shift+size > 32 {
			x |= uint64(m.R[o.v+1]) << 32
		}
	} else if o.kind == 'm' {
		shift = uint32(pos) & 7
		dst = m.loadBytes(o.v+uint32(pos>>3), int((shift+size+7)/8))
		for i, b := range dst {
			x |= uint64(b) << uint(8*i)
		}
	} else {
		stop("literal bit-field destination")
	}
	mask := (uint64(1) << size) - 1
	x = (x &^ (mask << shift)) | ((uint64(v) & mask) << shift)
	if o.kind == 'r' {
		m.R[o.v] = uint32(x)
		if shift+size > 32 {
			m.R[o.v+1] = uint32(x >> 32)
		}
	} else {
		for i := range dst {
			dst[i] = byte(x >> uint(8*i))
		}
		m.storeBytes(o.v+uint32(pos>>3), dst)
	}
}

func (m *Machine) compareChars(fillForm bool) {
	n, left := m.src(2), m.addr(1)
	length := n
	var fill uint32
	if fillForm {
		fill = m.src(1)
		length = m.src(2)
	}
	right := m.addr(1)
	var a, b uint32
	for n != 0 || length != 0 {
		a, b = fill, fill
		if n != 0 {
			a = m.read(left, 1)
		}
		if length != 0 {
			b = m.read(right, 1)
		}
		if a != b {
			break
		}
		if n != 0 {
			n--
			left++
		}
		if length != 0 {
			length--
			right++
		}
	}
	m.R[0], m.R[1], m.R[2], m.R[3] = n, left, length, right
	m.N, m.Z, m.V, m.C = int8(a) < int8(b), a == b, false, a < b
}

func (m *Machine) matchChars() {
	n, needle, size, text := m.src(2), m.addr(1), m.src(2), m.addr(1)
	for size >= n {
		i := uint32(0)
		for i < n && m.read(needle+i, 1) == m.read(text+i, 1) {
			i++
		}
		if i == n {
			m.R[0], m.R[1], m.R[2], m.R[3] = 0, needle+n, size-n, text+n
			m.nz(0, 4)
			m.C = false
			return
		}
		size--
		text++
	}
	m.R[0], m.R[1], m.R[2], m.R[3] = n, needle, 0, text+size
	m.nz(n, 4)
	m.C = false
}

// packed reads a signed VAX packed-decimal operand. The low nibble is the
// sign; an even digit count leaves the high nibble of the first byte unused.
func (m *Machine) packed(n, addr uint32) (string, bool) {
	if n > 31 {
		stop("invalid packed decimal length %d", n)
	}
	digits := make([]byte, 0, n)
	for i := uint32(0); i < n; i++ {
		pos := i + (1 - n%2)
		b := m.read(addr+pos/2, 1)
		if pos%2 == 0 {
			b >>= 4
		}
		d := byte(b & 15)
		if d > 9 {
			stop("invalid packed decimal digit")
		}
		if len(digits) > 0 || d != 0 {
			digits = append(digits, '0'+d)
		}
	}
	sign := m.read(addr+n/2, 1) & 15
	return string(digits), len(digits) > 0 && (sign == 11 || sign == 13)
}
func (m *Machine) comparePacked(four bool) {
	n, first := m.src(2), m.addr(1)
	n2 := n
	if four {
		n2 = m.src(2)
	}
	second := m.addr(1)
	a, negA := m.packed(n, first)
	b, negB := m.packed(n2, second)
	less := len(a) < len(b) || len(a) == len(b) && a < b
	m.Z = a == b && negA == negB
	m.N = negA && !negB || negA == negB && !m.Z && less != negA
	m.C, m.V = false, false
	m.R[0], m.R[1], m.R[2], m.R[3] = 0, first, 0, second
}

func (m *Machine) moveUntil() {
	n, src, esc, table, size, dst := m.src(2), m.addr(1), m.src(1), m.addr(1), m.src(2), m.addr(1)
	m.N, m.Z, m.V, m.C = int16(n) < int16(size), n == size, false, n < size
	for n > 0 && size > 0 {
		v := m.read(table+m.read(src, 1), 1)
		if v == esc {
			m.V = true
			break
		}
		m.put(operand{'m', dst}, 1, v)
		n--
		size--
		src++
		dst++
	}
	m.R[0], m.R[1], m.R[2], m.R[3], m.R[4], m.R[5] = n, src, 0, table, size, dst
}

func (m *Machine) translateAndFill() {
	n, src, fill, table, size, dst := m.src(2), m.addr(1), m.src(1), m.addr(1), m.src(2), m.addr(1)
	count := min(n, size)
	// Stage translated bytes so a page fault cannot leave an overlapping
	// source partly overwritten when the instruction is restarted.
	out := make([]byte, size)
	for i := uint32(0); i < count; i++ {
		out[i] = byte(m.read(table+m.read(src+i, 1), 1))
	}
	for i := count; i < size; i++ {
		out[i] = byte(fill)
	}
	m.storeBytes(dst, out)
	m.N, m.Z, m.V, m.C = int16(n) < int16(size), n == size, false, n < size
	m.R[0], m.R[1], m.R[2], m.R[3], m.R[4], m.R[5] = n-count, src+count, 0, table, 0, dst+size
}
