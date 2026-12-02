package vax

import "fmt"

// physical walks the 512-byte VAX page tables. P0 and P1 page-table bases
// are system virtual addresses; SBR is a physical base.
func (m *Machine) physical(va uint32, write bool) uint32 {
	pa, code := m.translate(va, write, m.mode, true)
	if code != 0xff {
		panic(pageFault{va, code, write})
	}
	return pa
}

type pageFault struct {
	va, code uint32
	write    bool
}

func (m *Machine) translate(va uint32, write bool, mode uint32, modify bool) (uint32, uint32) {
	if !m.mapped {
		return va & 0x3fffffff, 0xff
	}
	var address uint32
	system := func(s uint32) (uint32, bool) {
		page := (s & 0x7fffffff) >> 9
		return ((m.pageTables[4] &^ 3) + page*4) & 0x3fffffff, page < m.pageTables[5]&0x3fffff
	}
	if va >= 0x80000000 {
		a, ok := system(va)
		if !ok {
			return 0, 1
		}
		address = a
	} else {
		reg := 0
		if va >= 0x40000000 {
			reg = 2
		}
		page := (va & 0x3fffffff) >> 9
		limit := m.pageTables[reg+1] & 0x3fffff
		if reg == 0 && page >= limit || reg == 2 && page < limit {
			return 0, 1
		}
		table := (m.pageTables[reg] &^ 3) + page*4
		if table < 0x80000000 {
			stop("process page table outside system space %#x", table)
		}
		a, ok := system(table)
		if !ok {
			return 0, 3
		}
		pte := le.Uint32(m.mem(a, 4))
		if pte>>27&15 == 0 {
			return 0, 2
		}
		if pte>>31 == 0 {
			return 0, 6
		}
		address = (pte&0x1fffff)<<9 | table&511
	}
	b := m.mem(address, 4)
	pte := le.Uint32(b)
	prot := pte >> 27 & 15
	readModes := [16]int8{-1, -1, 0, 0, 3, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3}
	writeModes := [16]int8{-1, -1, 0, -1, 3, 1, 0, -1, 2, 1, 0, -1, 3, 2, 1, -1}
	limit := readModes[prot]
	if write {
		limit = writeModes[prot]
	}
	if int8(mode) > limit {
		return 0, 0
	}
	if pte>>31 == 0 {
		return 0, 4
	}
	if write && modify && pte&(1<<26) == 0 {
		le.PutUint32(b, pte|1<<26)
	}
	return (pte&0x1fffff)<<9 | va&511, 0xff
}
func (m *Machine) probe(write bool) {
	mode := max(m.previous, m.src(1)&3)
	length, addr := m.src(2), m.addr(1)
	m.N, m.Z, m.V = false, false, false
	for _, a := range [2]uint32{addr, addr + length - 1} {
		_, code := m.translate(a, write, mode, false)
		if code == 6 {
			panic(pageFault{a, code, write})
		}
		if code != 0xff && code != 4 {
			m.Z = true
			return
		}
	}
}

// spans validates every page before returning slices of RAM in virtual order.
func (m *Machine) spans(va uint32, n int, write bool) [][]byte {
	var result [][]byte
	for n > 0 {
		size := n
		if m.mapped {
			size = min(size, 512-int(va&511))
		}
		result = append(result, m.mem(m.physical(va, write), size))
		n -= size
		va += uint32(size)
	}
	return result
}
func (m *Machine) loadBytes(a uint32, n int) []byte {
	out := make([]byte, 0, n)
	for _, b := range m.spans(a, n, false) {
		out = append(out, b...)
	}
	return out
}
func (m *Machine) storeBytes(a uint32, data []byte) {
	for _, b := range m.spans(a, len(data), true) {
		copy(b, data)
		data = data[len(b):]
	}
}

func (m *Machine) dispatchPageFault(f pageFault) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("nested fault delivering page fault VA %#x: %v", f.va, p)
		}
	}()
	vector := uint32(0x20)
	if f.code&4 != 0 {
		vector = 0x24
	}
	m.vector(vector, m.ipl, false)
	param := f.code & 3
	if f.write {
		param |= 4
	}
	m.spans(m.R[sp]-8, 8, true)
	m.push(f.va)
	m.push(param)
	return nil
}

// readRAM inspects guest RAM without setting page-table modify bits or touching
// device registers. A corrupt page-table base is an inspection error.
func (m *Machine) readRAM(addr, size uint32, virtual bool) (_ []byte, err error) {
	if uint64(addr)+uint64(size) > 1<<32 || uint64(size) > uint64(len(m.RAM)) {
		return nil, fmt.Errorf("invalid RAM range")
	}
	if !virtual {
		if uint64(addr)+uint64(size) > uint64(len(m.RAM)) {
			return nil, fmt.Errorf("read outside physical RAM")
		}
		return m.RAM[addr : addr+size], nil
	}
	defer func() {
		if p := recover(); p != nil {
			if f, ok := p.(fault); ok {
				err = fmt.Errorf("reading virtual memory: %s", f)
			} else {
				panic(p)
			}
		}
	}()
	out := make([]byte, size)
	for off := uint32(0); off < size; {
		pa, code := m.translate(addr+off, false, 0, false)
		n := min(512-(addr+off)&511, size-off)
		if code != 0xff || uint64(pa)+uint64(n) > uint64(len(m.RAM)) {
			return nil, fmt.Errorf("unreadable RAM at VA %#x", addr+off)
		}
		copy(out[off:off+n], m.RAM[pa:pa+n])
		off += n
	}
	return out, nil
}
