package pdp10

import "fmt"

func (m *machine) monitorUUO(instruction, address uint64) error {
	base := (m.ubr & pageMask) << 9
	vector := base + 0o430
	oldFlags := m.flags &^ (stackTrap | arithmeticTrap)
	oldUser := m.flags&userMode != 0
	if oldUser {
		vector = base + 0o434
	}
	if m.trapDispatch {
		vector++
	}
	if vector >= uint64(len(m.memory)) || m.memory[vector] == 0 {
		return fmt.Errorf("monitor UUO %03o has no handler at %06o", instruction>>27, vector)
	}
	context := m.ubr | ubrSetAC | ubrSetBase
	operation := instruction &^ (1<<23 - 1)
	if m.ebr&klPaging != 0 {
		m.memory[base+0o424] = oldFlags<<18 | operation>>18
		m.memory[base+0o425] = m.pc
		m.memory[base+0o426] = address
		m.memory[base+0o427] = context
	} else {
		m.memory[base+0o424] = operation | address
		m.memory[base+0o425] = oldFlags<<18 | m.pc
		m.memory[base+0o426] = context
	}
	target := m.memory[vector]
	if oldUser {
		target |= 0o4000 << 18
	}
	m.setFlags(target, false)
	m.pc = target & halfMask
	return nil
}
