package vax

func (m *Machine) mtpr() {
	v, r := m.src(4), m.src(4)
	switch r {
	case 0, 1, 2, 3, 4:
		if r == m.stackIndex() {
			m.R[sp] = v
		} else {
			m.stacks[r] = v
		}
	case 16:
		m.pcbb = v & 0x3fffffff
	case 19:
		if v > 4 {
			stop("invalid AST level %d", v)
		}
		m.ast = v
	case 20:
		if v > 15 {
			stop("invalid software interrupt level %#x", v)
		}
		if v != 0 {
			m.sisr |= 1 << v
		}
	case 21:
		m.sisr = v & 0xfffe
	case 24:
		m.timer.write(m.Instructions, v)
		if v&0x80 != 0 {
			m.timerDelivered = false
		}
	case 25:
		m.timer.next = v
	case 27:
		m.todBase = v - uint32(m.Instructions/10000)
	case 51:
		m.sbiMaintenance = v & 0xfffff900
	case 50:
		m.sbiComparator = v & 0x7fff0000
	case 52:
		m.sbiError = v & 0x8000 // corrected-read-data interrupt enable
	case 18:
		m.ipl = v & 31
	case 8, 10, 12:
		m.pageTables[r-8] = v &^ 3
	case 9, 11, 13:
		m.pageTables[r-8] = v & 0x3fffff
	case 56:
		m.mapped = v&1 != 0
	case 57, 58, 63: // No cached translations to invalidate or find.
	case 54: // SBI quadword clear
		if v&0xc0000007 != 0 {
			stop("invalid SBIQC address %#x", v)
		}
		clear(m.mem(v, 8))
	case 48:
		m.sbiFault = (m.sbiFault&^0x03140000 | v&0x03140000) &^ (v & 0x00080000)
	case 17:
		m.SCBB = v &^ 511
	case 32:
		m.rxEnable = v&64 != 0
		if !m.rxEnable {
			m.rxDelivered = false
		}
	case 34:
		m.txEnable = v&64 != 0
		if !m.txEnable {
			m.txDelivered = false
		}
	case 35:
		m.txDelivered = false
		switch (v >> 8) & 15 {
		case 0:
			if _, err := m.serial.Write([]byte{byte(v)}); err != nil {
				stop("console transmit: %v", err)
			}
			m.screen.WriteByte(byte(v))
		case 3: // Console front-end communication region, hardware revision bytes.
			var value uint32
			switch v & 127 {
			case 0o144, 0o152:
				value = 1
			case 0o153, 0o155:
				value = 12
			case 0o154:
				value = 18
			}
			m.consoleReply = 0x300 | value
		default:
			if v == 0xf03 || v == 0xf04 {
				break
			} // Warm and cold restart flags are clear at power-on.
			stop("unsupported console selection %#x", v)
		}
	default:
		stop("unimplemented MTPR %#x value %#x", r, v)
	}
	m.nz(v, 4)
	m.C = false
}

func (m *Machine) mfpr() {
	r := m.src(4)
	dst := m.operand(4)
	var v uint32
	switch r {
	case 0, 1, 2, 3, 4:
		if r == m.stackIndex() {
			v = m.R[sp]
		} else {
			v = m.stacks[r]
		}
	case 16:
		v = m.pcbb
	case 19:
		v = m.ast
	case 21:
		v = m.sisr
	case 24:
		v = m.timer.control
	case 25:
		v = m.timer.next
	case 26:
		v = m.timer.count
	case 27:
		v = m.todBase + uint32(m.Instructions/10000)
	case 49:
		v = 0 // No entries in the diagnostic silo.
	case 50:
		v = m.sbiComparator
	case 51:
		v = m.sbiMaintenance
	case 53:
		v = m.sbiTimeout
	case 48:
		v = m.sbiFault
	case 52:
		v = m.sbiError
	case 18:
		v = m.ipl
	case 32:
		if m.consoleReply != 0 || m.receiveReady() {
			v = 0x80
		}
		if m.rxEnable {
			v |= 64
		}
	case 33:
		m.rxDelivered = false
		if m.consoleReply != 0 {
			v, m.consoleReply = m.consoleReply, 0
		} else if m.receiveReady() {
			var c [1]byte
			if _, err := m.serial.Read(c[:]); err != nil {
				stop("console receive: %v", err)
			}
			m.rxNext = m.Instructions + 1042 // 10 serial bits at 9600 baud.
			v = uint32(c[0])
		}
	case 34:
		available, _, err := m.serial.WriteCapacity()
		if err != nil {
			stop("console capacity: %v", err)
		}
		if available > 0 {
			v = 0x80
		}
		if m.txEnable {
			v |= 64
		}
	case 8, 9, 10, 11, 12, 13:
		v = m.pageTables[r-8]
	case 45:
		v = 0xff // 11/780 control-store data readback.
	case 40:
		v = 0 // No optional accelerator installed.
	case 56:
		if m.mapped {
			v = 1
		}
	case 62: // VAX-11/780 system ID
		v = 0x01380001 // type 1, ECO 7, serial 1
	case 17:
		v = m.SCBB
	default:
		stop("unimplemented MFPR %#x", r)
	}
	m.put(dst, 4, v)
	m.nz(v, 4)
	m.C = false
}
