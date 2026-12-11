package pdp10

import "fmt"

const (
	ubrSetAC         = 0o400000000000
	ubrSetBase       = 0o100000000000
	ubrACMask        = 0o007700000000
	pageMask         = 0o3777
	enablePaging     = 0o20000
	klPaging         = 0o40000
	userMode         = 0o10000
	enablePageAccess = 0o400000
	enablePageWrite  = 0o100000
)

type pageFault struct {
	address         uint64
	write           bool
	pte             uint64
	pc, instruction uint64
	io, byteIO      bool
	user            bool
}

func (f pageFault) Error() string {
	operation := "read"
	if f.write {
		operation = "write"
	}
	return fmt.Sprintf("page fault on %s at %06o (PTE %06o)", operation, f.address, f.pte)
}

func (m *machine) physicalAddress(address uint64, write bool) uint64 {
	physical, _ := m.translate(address, write, false)
	return physical
}

func (m *machine) userMap(previous bool) bool {
	return m.flags&userMode != 0 || previous && m.flags&0o4000 != 0
}

func (m *machine) translate(address uint64, write, previous bool) (uint64, uint64) {
	if m.ebr&enablePaging == 0 {
		return address, 0o160000000000
	}
	if m.ebr&klPaging != 0 {
		return m.klPhysicalAddress(address, write, previous)
	}
	page := address >> 9
	executive := (m.ebr & pageMask) << 9
	user := (m.ubr & pageMask) << 9
	hasUserMap := m.userMap(previous)
	var table uint64
	switch {
	case hasUserMap:
		table = user + page/2
	case page < 0o340:
		table = executive + 0o600 + page/2
	case page < 0o400:
		table = user + 0o400 + (page-0o340)/2
	default:
		table = executive + 0o200 + (page-0o400)/2
	}
	if table >= uint64(len(m.memory)) {
		panic(pageFault{address: address, write: write, user: m.userMap(previous)})
	}
	pte := m.memory[table]
	if page&1 == 0 {
		pte >>= 18
	}
	pte &= halfMask
	physical := (pte&pageMask)<<9 | address&511
	if pte&enablePageAccess == 0 || write && pte&enablePageWrite == 0 || physical >= uint64(len(m.memory)) {
		panic(pageFault{address: address, write: write, pte: pte, user: m.userMap(previous)})
	}
	status := uint64(0o101000000000)
	if pte&enablePageWrite != 0 {
		status |= 0o040000000000
	}
	if pte&0o40000 != 0 {
		status |= 0o020000000000
	}
	if pte&0o20000 != 0 {
		status |= 0o002000000000
	}
	return physical, status
}

func (m *machine) pagerControl(ac, address uint64) error {
	switch ac {
	case 1: // RDUBR
		m.writeOperand(address, m.ubr|ubrSetAC|ubrSetBase)
	case 2: // CLRPT, there is no translation cache.
	case 3: // WRUBR
		value := m.readOperand(address)
		if value&ubrSetAC != 0 {
			m.ubr = (m.ubr &^ ubrACMask) | value&ubrACMask
			m.updateACBlock()
		}
		if value&ubrSetBase != 0 {
			m.ubr = (m.ubr &^ pageMask) | value&pageMask
		}
	case 4: // WREBR
		m.ebr = address & (klPaging | enablePaging | pageMask)
		m.updateACBlock()
	case 5: // RDEBR
		m.writeOperand(address, m.ebr)
	default:
		return fmt.Errorf("unsupported pager function %o", ac)
	}
	return nil
}

const (
	klWrite         = 0o020000000000
	klCache         = 0o004000000000
	klStorageMedium = 0o000077000000
	klCSTAge        = 0o770000000000
	physicalMask    = 0o3777777
)

func (m *machine) klPhysicalAddress(address uint64, write, previous bool) (uint64, uint64) {
	fault := pageFault{address: address, write: write, user: m.userMap(previous)}
	read := func(physical uint64) uint64 {
		physical &= physicalMask
		if physical >= uint64(len(m.memory)) {
			panic(fault)
		}
		return m.memory[physical]
	}
	updateCST := func(pointer uint64, modified bool) {
		if m.auxiliary[1] == 0 {
			return
		}
		entry := (m.auxiliary[1] + pointer&pageMask) & physicalMask
		word := read(entry)
		if word&klCSTAge == 0 {
			panic(fault)
		}
		word = word&m.auxiliary[3] | m.auxiliary[2]
		if modified {
			word |= 1
		}
		m.memory[entry] = word
	}
	base := m.ebr & pageMask
	if m.userMap(previous) {
		base = m.ubr & pageMask
	}
	pointer := read(base<<9 + 0o540)
	permissions := uint64(klWrite | klCache)
	for depth := 0; ; depth++ {
		if depth >= 64 {
			panic(fault)
		}
		fault.pte = pointer
		permissions &= pointer
		switch pointer >> 33 {
		case 1:
		case 2:
			pointer = read(m.auxiliary[0] + pointer&halfMask)
		case 3:
			if pointer>>18&511 != 0 {
				panic(fault)
			}
			indirect := read(m.auxiliary[0] + pointer&halfMask)
			if indirect&klStorageMedium != 0 {
				panic(fault)
			}
			pointer = read((indirect & pageMask) << 9)
			continue
		default:
			panic(fault)
		}
		break
	}
	entry := address >> 9
	for depth := 0; ; depth++ {
		if depth >= 64 || pointer&klStorageMedium != 0 {
			panic(fault)
		}
		updateCST(pointer, false)
		pointer = read((pointer&pageMask)<<9 | entry)
		fault.pte = pointer
		permissions &= pointer
		switch pointer >> 33 {
		case 1:
		case 2:
			pointer = read(m.auxiliary[0] + pointer&halfMask)
		case 3:
			entry = pointer >> 18 & 511
			pointer = read(m.auxiliary[0] + pointer&halfMask)
			continue
		default:
			panic(fault)
		}
		break
	}
	fault.pte = pointer
	if pointer&klStorageMedium != 0 || write && permissions&klWrite == 0 {
		panic(fault)
	}
	updateCST(pointer, write)
	physical := (pointer&pageMask)<<9 | address&511
	if physical >= uint64(len(m.memory)) {
		panic(fault)
	}
	status := uint64(0o101000000000)
	if permissions&klWrite != 0 {
		status |= 0o020000000000
	}
	if permissions&klCache != 0 {
		status |= 0o002000000000
	}
	return physical, status
}

func (m *machine) updateACBlock() {
	block := uint64(0)
	if m.ebr&enablePaging != 0 {
		block = (m.ubr >> 27) & 7
	}
	m.ac = &m.accumulatorBlocks[block]
}

func (m *machine) handlePageFault(fault pageFault, pc uint64) bool {
	base := (m.ubr&pageMask)<<9 + 0o500
	isKL := m.ebr&klPaging != 0
	last := base + 2
	if isKL {
		last++
	}
	if last >= uint64(len(m.memory)) || m.memory[last] == 0 {
		return false
	}
	status := fault.address | 0o001000000000
	if fault.user || m.flags&userMode != 0 {
		status |= 0o400000000000
	}
	if fault.io {
		status |= 0o200200000000
		if fault.byteIO {
			status |= 0o000020000000
		}
	} else if fault.write {
		status |= 0o010000000000
	}
	if !isKL && fault.pte&enablePageAccess != 0 {
		status |= 0o100000000000
		if fault.pte&0o40000 != 0 {
			status |= 0o020000000000
		}
	}
	m.memory[base] = status
	m.memory[base+1] = m.flags<<18 | pc
	if isKL {
		m.memory[base+1] = m.flags << 18
		m.memory[base+2] = pc
	}
	target := m.memory[last]
	m.setFlags(target, false)
	m.pc = target & halfMask
	return true
}

func (m *machine) mapAddress(address uint64) (word uint64) {
	user := uint64(0)
	previous := m.pxct&4 != 0
	if m.userMap(previous) {
		user = 0o400000000000
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			if _, ok := recovered.(pageFault); ok {
				word = user | 0o001000000000 | address
				return
			}
			panic(recovered)
		}
	}()
	physical, status := m.translate(address, false, previous)
	return user | status | physical
}
