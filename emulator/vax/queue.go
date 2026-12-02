package vax

// The interlocked queues hold signed links relative to the link's entry.
// A machine runs one CPU, so a checked sequence of writes is indivisible.
func (m *Machine) queue(op uint32) {
	insert := op < 0x5e
	tail := op&1 != 0
	var entry, head uint32
	var dst operand
	if insert {
		entry, head = m.addr(1), m.addr(8)
	} else {
		head = m.addr(8)
		dst = m.operand(4)
		m.checkDest(dst, 4)
	}
	if head&7 != 0 || insert && (entry&7 != 0 || entry == head) || !insert && dst.kind == 'm' && dst.v == head {
		stop("invalid interlocked queue address")
	}
	first := m.read(head, 4)
	if first&6 != 0 {
		stop("misaligned queue link")
	}
	m.N, m.Z, m.V, m.C = false, false, false, false
	if first&1 != 0 {
		m.V, m.C = !insert, true
		return
	}
	m.checkDest(operand{'m', head}, 4)
	if !insert && first == 0 {
		m.put(dst, 4, head)
		m.Z, m.V = true, true
		return
	}
	prev, next := head, head
	if insert {
		if tail {
			prev = head + m.read(head+4, 4)
		} else {
			next = head + first
		}
	} else {
		if tail {
			entry = head + m.read(head+4, 4)
			prev = entry + m.read(entry+4, 4)
		} else {
			entry = head + first
			next = entry + m.read(entry, 4)
		}
	}
	if (prev|next|entry)&7 != 0 {
		stop("misaligned queue entry")
	}
	m.checkDest(operand{'m', prev}, 4)
	m.checkDest(operand{'m', next + 4}, 4)
	if insert {
		m.spans(entry, 8, true)
		m.put(operand{'m', entry}, 4, next-entry)
		m.put(operand{'m', entry + 4}, 4, prev-entry)
		m.put(operand{'m', prev}, 4, entry-prev)
		m.put(operand{'m', next + 4}, 4, entry-next)
		m.Z = first == 0
	} else {
		m.put(operand{'m', prev}, 4, next-prev)
		m.put(operand{'m', next + 4}, 4, prev-next)
		m.put(dst, 4, entry)
		m.Z = prev == head && next == head
	}
}

func (m *Machine) absoluteQueue(insert bool) {
	entry := m.addr(1)
	var prev, next uint32
	var dst operand
	if insert {
		prev = m.addr(1)
		next = m.read(prev, 4)
		m.spans(entry, 8, true)
	} else {
		dst = m.operand(4)
		m.checkDest(dst, 4)
		next, prev = m.read(entry, 4), m.read(entry+4, 4)
	}
	m.checkDest(operand{'m', prev}, 4)
	m.checkDest(operand{'m', next + 4}, 4)
	m.N, m.Z, m.C = int32(next) < int32(prev), next == prev, next < prev
	m.V = false
	if insert {
		m.put(operand{'m', entry}, 4, next)
		m.put(operand{'m', entry + 4}, 4, prev)
		m.put(operand{'m', next + 4}, 4, entry)
		m.put(operand{'m', prev}, 4, entry)
	} else {
		m.V = entry == prev
		if !m.V {
			m.put(operand{'m', prev}, 4, next)
			m.put(operand{'m', next + 4}, 4, prev)
		}
		m.put(dst, 4, entry)
	}
}
