package vax

// The CPU advances virtual time at one microsecond per instruction.
type intervalTimer struct {
	control, next, count uint32
	base                 uint64
}

func (t *intervalTimer) advance(now uint64) {
	if t.control&1 != 0 {
		elapsed := now - t.base
		remaining := uint64(1)<<32 - uint64(t.count)
		if elapsed >= remaining {
			elapsed -= remaining
			period := uint64(1)<<32 - uint64(t.next)
			if t.control&0x80 != 0 || elapsed >= period {
				t.control |= 0x80000000
			}
			t.control |= 0x80
			t.count = t.next
			elapsed %= period
		}
		t.count += uint32(elapsed)
	}
	t.base = now
}
func (t *intervalTimer) write(now uint64, v uint32) {
	t.advance(now)
	t.control = (t.control&^(v&0x80000080))&^0x41 | v&0x41
	if v&0x10 != 0 {
		t.count = t.next
	}
	if v&0x20 != 0 && v&1 == 0 {
		t.count++
		if t.count == 0 {
			t.control |= 0x80
			t.count = t.next
		}
	}
}

// vector switches into kernel mode and pushes the architectural PC/PSL frame.
func (m *Machine) vector(offset, priority uint32, interrupt bool) {
	addr := m.SCBB + offset
	handler := le.Uint32(m.mem(addr, 4))
	if handler&2 != 0 || handler&^3 == 0 {
		stop("invalid SCB vector %#x at %#x", handler, addr)
	}
	status := m.status()
	m.stacks[m.stackIndex()] = m.R[sp]
	m.previous, m.mode = m.mode, 0
	if interrupt {
		m.previous = 0
	} else if handler&1 != 0 {
		priority = 31
	}
	m.interruptStack = m.interruptStack || handler&1 != 0
	m.ipl = priority
	m.R[sp] = m.stacks[m.stackIndex()]
	m.spans(m.R[sp]-8, 8, true)
	m.push(status)
	m.push(m.R[pc])
	m.R[pc] = handler &^ 3
	m.psw = 0
	m.N, m.Z, m.V, m.C = false, false, false, false
}
func (m *Machine) pendingInterrupt() bool {
	m.timer.advance(m.Instructions)
	if m.ipl < 24 && !m.timerDelivered && m.timer.control&0xc0 == 0xc0 {
		m.vector(0xc0, 24, true)
		m.timerDelivered = true
		return true
	}
	if u := m.uba; u != nil {
		if m.Instructions%2048 == 0 {
			u.receive()
		}
		if m.ipl < 21 && u.irq && u.control&0x20 != 0 {
			m.vector(0x14c, 21, true)
			return true
		}
	}
	if m.ipl < 21 && m.mba != nil && m.mba.irq {
		m.vector(0x160, 21, true)
		m.mba.irq = false
		return true
	}
	if m.ipl < 20 {
		if m.rxEnable && !m.rxDelivered && (m.consoleReply != 0 || m.receiveReady()) {
			m.vector(0xf8, 20, true)
			m.rxDelivered = true
			return true
		}
		if m.txEnable && !m.txDelivered {
			n, _, _ := m.serial.WriteCapacity()
			if n > 0 {
				m.vector(0xfc, 20, true)
				m.txDelivered = true
				return true
			}
		}
	}
	for level := uint32(15); level > m.ipl; level-- {
		if m.sisr&(1<<level) != 0 {
			m.vector(0x80+4*level, level, true)
			m.sisr &^= 1 << level
			return true
		}
	}
	return false
}

func (m *Machine) receiveReady() bool { return m.Instructions >= m.rxNext && m.serial.HasInput() }
