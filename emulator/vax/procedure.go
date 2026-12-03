package vax

import "math/bits"

const (
	ap = 12
	fp = 13
)

// call constructs the stack frame consumed by the VAX RET instruction.
func (m *Machine) call(stackArgs bool) {
	var arg uint32
	if stackArgs {
		arg = m.src(4)
	} else {
		arg = m.addr(1)
	}
	target := m.addr(1)
	mask := m.read(target, 2)
	if mask&0x3000 != 0 {
		stop("reserved procedure entry mask %#x", mask)
	}
	top := m.R[sp]
	if stackArgs {
		top -= 4
	}
	align := top & 3
	frame := (top &^ 3) - uint32(20+4*bits.OnesCount32(mask&0xfff))
	// Validate the whole frame before the first write.
	m.spans(frame, int(m.R[sp]-frame), true)
	if stackArgs {
		m.push(arg)
	}
	m.R[sp] &= ^uint32(3)
	for i := 11; i >= 0; i-- {
		if mask&(1<<i) != 0 {
			m.push(m.R[i])
		}
	}
	m.push(m.R[pc])
	m.push(m.R[fp])
	m.push(m.R[ap])
	flags := align<<30 | (mask&0xfff)<<16 | uint32(m.psw&0xffe0)
	if stackArgs {
		flags |= 1 << 29
		m.R[ap] = top
	} else {
		m.R[ap] = arg
	}
	m.push(flags)
	m.push(0)
	m.R[fp] = m.R[sp]
	m.R[pc] = target + 2
	m.psw = (m.psw &^ 0xe0) | uint16((mask>>8)&0x80|(mask>>9)&0x20)
	m.N, m.Z, m.V, m.C = false, false, false, false
}
func (m *Machine) ret() {
	frame := m.R[fp]
	flags := m.read(frame+4, 4)
	m.R[ap], m.R[fp], m.R[pc] = m.read(frame+8, 4), m.read(frame+12, 4), m.read(frame+16, 4)
	top := frame + 20
	for i := 0; i <= 11; i++ {
		if flags&(1<<(16+i)) != 0 {
			m.R[i] = m.read(top, 4)
			top += 4
		}
	}
	top += flags >> 30
	if flags&(1<<29) != 0 {
		top += 4 + 4*(m.read(top, 4)&255)
	}
	m.R[sp] = top
	m.psw = m.psw&^0xf0 | uint16(flags&0xf0)
	m.N, m.Z, m.V, m.C = flags&8 != 0, flags&4 != 0, flags&2 != 0, flags&1 != 0
}
func (m *Machine) quad(o operand) (lo, hi uint32) {
	switch o.kind {
	case 'i':
		return o.v, 0
	case 'r':
		if o.v >= 14 {
			stop("invalid quad register pair")
		}
		return m.R[o.v], m.R[o.v+1]
	default:
		return m.read(o.v, 4), m.read(o.v+4, 4)
	}
}
func (m *Machine) putQuad(o operand, lo, hi uint32) {
	switch o.kind {
	case 'r':
		if o.v >= 14 {
			stop("invalid quad register pair")
		}
		m.R[o.v], m.R[o.v+1] = lo, hi
	case 'm':
		var buf [8]byte
		b := buf[:]
		le.PutUint32(b, lo)
		le.PutUint32(b[4:], hi)
		m.storeBytes(o.v, b)
	default:
		stop("literal destination")
	}
}

func (m *Machine) pushPopRegs(push bool) {
	regs := m.src(2) & 0x7fff
	n := bits.OnesCount32(regs) * 4
	if n == 0 {
		return
	}
	if push {
		m.spans(m.R[sp]-uint32(n), n, true)
		for i := 14; i >= 0; i-- {
			if regs&(1<<i) != 0 {
				m.push(m.R[i])
			}
		}
	} else {
		m.spans(m.R[sp], n, false)
		for i := 0; i <= 14; i++ {
			if regs&(1<<i) != 0 {
				v := m.read(m.R[sp], 4)
				m.R[sp] += 4
				m.R[i] = v
			}
		}
	}
}

func (m *Machine) movc(fillForm bool) {
	n, src := m.src(2), m.addr(1)
	fill := byte(0)
	size := n
	if fillForm {
		fill = byte(m.src(1))
		size = m.src(2)
	}
	dst := m.addr(1)
	copied := min(n, size)
	out := make([]byte, size)
	if copied > 0 {
		copy(out, m.loadBytes(src, int(copied)))
	}
	for i := copied; i < size; i++ {
		out[i] = fill
	}
	m.storeBytes(dst, out)
	m.R[0], m.R[1], m.R[2], m.R[3], m.R[4], m.R[5] = n-copied, src+copied, 0, dst+size, 0, 0
	m.N, m.Z, m.V, m.C = int16(n) < int16(size), n == size, false, n < size
}
