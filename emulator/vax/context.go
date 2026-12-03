package vax

func (m *Machine) context(load bool) {
	if m.mode != 0 {
		stop("privileged context instruction")
	}
	pcb := m.mem(m.pcbb, 96)
	if load {
		for i := 0; i < 4; i++ {
			m.stacks[i] = le.Uint32(pcb[i*4:])
		}
		for i := 0; i < 14; i++ {
			m.R[i] = le.Uint32(pcb[16+i*4:])
		}
		for i := 0; i < 4; i++ {
			m.pageTables[i] = le.Uint32(pcb[80+i*4:])
		}
		m.ast = m.pageTables[1] >> 24 & 7
		m.pageTables[1] &= 0x3fffff
		m.pageTables[3] &= 0x3fffff
		if m.interruptStack {
			m.stacks[4] = m.R[sp]
		}
		m.interruptStack = false
		m.R[sp] = m.stacks[0] - 8
		m.storeBytes(m.R[sp], pcb[72:80])
	} else {
		target, psl := m.read(m.R[sp], 4), m.read(m.R[sp]+4, 4)
		m.R[sp] += 8
		if !m.interruptStack {
			m.stacks[0] = m.R[sp]
			m.R[sp] = m.stacks[4]
			m.interruptStack = true
			m.ipl = max(m.ipl, 1)
		}
		for i := 0; i < 4; i++ {
			le.PutUint32(pcb[i*4:], m.stacks[i])
		}
		for i := 0; i < 14; i++ {
			le.PutUint32(pcb[16+i*4:], m.R[i])
		}
		le.PutUint32(pcb[72:], target)
		le.PutUint32(pcb[76:], psl)
	}
}

func (m *Machine) changeMode(mode uint32) {
	code := uint32(signed(m.src(2), 2))
	if m.interruptStack {
		stop("CHM on interrupt stack")
	}
	handler := le.Uint32(m.mem(m.SCBB+0x40+4*mode, 4))
	status := m.status()
	m.stacks[m.mode] = m.R[sp]
	m.previous, m.mode = m.mode, min(m.mode, mode)
	m.R[sp] = m.stacks[m.mode]
	m.spans(m.R[sp]-12, 12, true)
	m.push(status)
	m.push(m.R[pc])
	m.push(code)
	m.R[pc] = handler &^ 3
	m.psw = 0
	m.N, m.Z, m.V, m.C = false, false, false, false
}
