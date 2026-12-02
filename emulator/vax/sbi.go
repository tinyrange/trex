package vax

import "fmt"

const nexusBase = 0x20000000

type busTimeout uint32

// readNexus handles the two memory controllers and the first MASSBUS adapter.
// An empty backplane slot causes a real machine check during VMB enumeration.
func (m *Machine) readNexus(addr uint32, w int) uint32 {
	slot := (addr - nexusBase) >> 13
	reg := addr & 0x1fff
	if slot == 1 || slot == 2 {
		if w != 4 {
			stop("unsupported memory-controller read at %#x width %d", addr, w)
		}
		half := uint32(len(m.RAM)) / 2
		switch reg {
		case 0:
			if half > 4<<20 {
				return ((half>>20)-1)<<9 | 0x68
			}
			kind := uint32(0x10)
			if half <= 1<<20 {
				kind = 8
			}
			return ((half>>16)-1)<<9 | kind
		case 4:
			return (slot-1)*(half>>16)<<15 | 0x3000
		case 8:
			return m.mcrError[slot-1][0]
		case 12:
			if len(m.RAM) > 8<<20 {
				return m.mcrError[slot-1][1]
			}
		}
		stop("unsupported memory-controller register at %#x", addr)
	}
	if slot == 3 && m.uba != nil {
		return m.uba.reg(addr, false, 0)
	}
	if slot == 8 {
		if reg%4 != 0 || w != 4 {
			stop("unaligned MASSBUS read %#x width %d", addr, w)
		}
		value := m.mba.read(reg)
		if reg >= 0x400 && reg < 0x800 {
			value |= m.mba.status & 0xffff0000
		}
		return value
	}
	panic(busTimeout(addr))
}
func (m *Machine) machineCheck(addr uint32) (err error) {
	before := *m
	defer func() {
		if p := recover(); p != nil {
			*m = before
			switch p.(type) {
			case fault, busTimeout, pageFault:
				err = fmt.Errorf("machine check at %#x: %v", addr, p)
			default:
				panic(p)
			}
		}
	}()
	vector := uint64(m.SCBB) + 4
	if vector+4 > uint64(len(m.RAM)) {
		return fmt.Errorf("machine check outside SCB")
	}
	handler := le.Uint32(m.RAM[vector:])
	if handler&2 != 0 || handler&^3 == 0 {
		return fmt.Errorf("invalid machine-check vector %#x", handler)
	}
	oldPSL := m.status()
	m.stacks[m.stackIndex()] = m.R[sp]
	m.previous, m.mode, m.interruptStack, m.ipl = m.mode, 0, true, 31
	top := m.stacks[4]
	var frame [52]byte
	le.PutUint32(frame[:], 40)
	le.PutUint32(frame[16:], addr)
	m.sbiTimeout = addr >> 2
	le.PutUint32(frame[32:], m.sbiTimeout)
	le.PutUint32(frame[40:], 0x1000)
	le.PutUint32(frame[44:], m.R[pc])
	le.PutUint32(frame[48:], oldPSL)
	m.storeBytes(top-52, frame[:])
	m.R[sp], m.R[pc] = top-52, handler&^3
	m.N, m.Z, m.V, m.C = false, false, false, false
	return nil
}

func (m *Machine) status() uint32 {
	cc := uint32(0)
	for _, flag := range []bool{m.N, m.Z, m.V, m.C} {
		cc *= 2
		if flag {
			cc++
		}
	}
	var is uint32
	if m.interruptStack {
		is = 1 << 26
	}
	return is | m.mode<<24 | m.previous<<22 | m.ipl<<16 | uint32(m.psw) | cc
}

func (m *Machine) stackIndex() uint32 {
	if m.interruptStack {
		return 4
	}
	return m.mode
}
func (m *Machine) rei() {
	top := m.R[sp]
	target, psl := m.read(top, 4), m.read(top+4, 4)
	cur, prev, ipl := psl>>24&3, psl>>22&3, psl>>16&31
	is := psl&(1<<26) != 0
	if psl&0xf820ff00 != 0 || cur < m.mode || cur != 0 && (is || ipl != 0 || cur > prev) || cur == 0 && (is && (!m.interruptStack || ipl == 0) || ipl > m.ipl) {
		stop("invalid or unsupported REI PSL %#x", psl)
	}
	m.stacks[m.stackIndex()] = top + 8
	m.mode, m.previous, m.ipl, m.interruptStack = cur, prev, ipl, is
	if !is && cur >= m.ast {
		m.sisr |= 4
	}
	m.R[sp], m.R[pc] = m.stacks[m.stackIndex()], target
	m.psw = uint16(psl) & 0xf0
	m.N, m.Z, m.V, m.C = psl&8 != 0, psl&4 != 0, psl&2 != 0, psl&1 != 0
}
