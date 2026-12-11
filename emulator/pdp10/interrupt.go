package pdp10

import "fmt"

type interrupts struct {
	aprEnable, aprStatus, aprLevel uint64
	enabled, active, requests      uint64
	on                             bool
}

func (i *interrupts) writeAPR(control uint64) bool {
	mask := control & 0o7760
	i.aprLevel = control & 7
	if control&0o100000 != 0 {
		i.aprEnable |= mask
	}
	if control&0o40000 != 0 {
		i.aprEnable &^= mask
	}
	if control&0o20000 != 0 {
		i.aprStatus &^= mask
	}
	if control&0o10000 != 0 {
		i.aprStatus |= mask
	}
	strobe := i.aprStatus&0o2000 != 0
	i.aprStatus &^= 0o2000
	return strobe
}

func (i *interrupts) readAPR() uint64 {
	word := i.aprStatus | i.aprLevel
	if i.aprStatus&i.aprEnable != 0 {
		word |= 0o10
	}
	return word
}

func (i *interrupts) writePI(control uint64) {
	mask := control & 0o177
	if control&0o10000 != 0 {
		i.on, i.active, i.enabled, i.requests = false, 0, 0, 0
	}
	if control&0o20000 != 0 {
		i.requests &^= mask
	}
	if control&0o4000 != 0 {
		i.requests |= mask
	}
	if control&0o2000 != 0 {
		i.enabled |= mask
	}
	if control&0o1000 != 0 {
		i.enabled &^= mask
	}
	if control&0o200 != 0 {
		i.on = true
	}
	if control&0o400 != 0 {
		i.on = false
	}
}

func (i *interrupts) readPI() uint64 {
	word := i.active<<8 | i.enabled
	if i.on {
		word |= 0o200
	}
	return word
}

func (i *interrupts) dismiss() {
	for mask := uint64(0o100); mask != 0; mask >>= 1 {
		if i.active&mask != 0 {
			i.active &^= mask
			return
		}
	}
}

func (m *machine) interruptControl(ac, address uint64) error {
	switch ac {
	case 0: // APRID: DEC microcode 130, serial 4097.
		m.write(address, 0o470130010001)
	case 4:
		if m.interrupts.writeAPR(address) {
			m.serviceConsole()
		}
	case 5:
		m.write(address, m.interrupts.aprEnable<<18|m.interrupts.readAPR())
	case 6, 7:
		if (m.interrupts.readAPR()&address != 0) == (ac == 7) {
			m.pc = (m.pc + 1) & halfMask
		}
	case 0o14:
		m.interrupts.writePI(address)
	case 0o15:
		m.write(address, m.interrupts.requests<<18|m.interrupts.readPI())
	case 0o16, 0o17:
		if (m.interrupts.readPI()&address != 0) == (ac == 0o17) {
			m.pc = (m.pc + 1) & halfMask
		}
	default:
		return fmt.Errorf("unsupported APR or PI function %o", ac)
	}
	return nil
}

func (m *machine) pendingInterrupt() (bool, error) {
	i := &m.interrupts
	if !i.on {
		return false, nil
	}
	requests := i.requests
	if i.aprLevel != 0 && i.aprEnable&i.aprStatus != 0 {
		requests |= 1 << (7 - i.aprLevel)
	}
	diskLevel := m.disk.interruptLevel()
	if diskLevel != 0 {
		requests |= 1 << (7 - diskLevel)
	}
	requests &= i.enabled
	executive := (m.ebr & pageMask) << 9
	for level := uint64(1); level <= 7; level++ {
		mask := uint64(1) << (7 - level)
		if i.active&mask != 0 {
			break
		}
		if requests&mask == 0 {
			continue
		}
		oldFlags := m.flags
		m.flags = 0
		instruction, err := m.interruptVector(executive, level, diskLevel)
		if err != nil {
			return false, err
		}
		operation, ac := instruction>>27, instruction>>23&15
		if operation != 0o264 && (operation != 0o254 || ac != 7) {
			return false, fmt.Errorf("PI level %d invalid vector instruction %012o", level, instruction)
		}
		address, err := m.effective(instruction)
		if err != nil {
			return false, err
		}
		if operation == 0o264 {
			m.write(address, oldFlags<<18|m.pc)
			m.pc = (address + 1) & halfMask
		} else {
			m.write(address, oldFlags<<18)
			m.write(address+1, m.pc)
			m.flags = (m.read(address+2) >> 18) & 0o777740
			m.pc = m.read(address+3) & halfMask
		}
		i.active |= mask
		return true, nil
	}
	return false, nil
}

func (m *machine) interruptVector(executive, level, diskLevel uint64) (uint64, error) {
	vector := executive + 0o40 + level*2
	if diskLevel != level {
		if vector >= uint64(len(m.memory)) {
			return 0, fmt.Errorf("PI level %d vector beyond memory at %06o", level, vector)
		}
		return m.memory[vector], nil
	}
	base := m.memory[executive+0o101] & halfMask
	if base == 0 {
		return 0, fmt.Errorf("PI level %d has no UBA1 vector table", level)
	}
	m.disk.interruptPending = false
	m.disk.registers[rpCS1] &^= 0o100
	return m.read(base + 0o254/4), nil
}
