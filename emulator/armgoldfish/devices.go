package armgoldfish

import (
	"fmt"
)

func (m *Machine) busRead(offset uint32) uint32 {
	if offset == 0 {
		if m.device < len(m.devices) {
			m.device++
		}
		if m.device < len(m.devices) {
			return 8 // Present the next device.
		}
		m.irq(1, false)
	}
	if m.device < 0 || m.device >= len(m.devices) {
		return 0
	}
	device := m.devices[m.device]
	switch offset {
	case 8:
		return uint32(len(device.name))
	case 12:
		return device.id
	case 16:
		return device.base
	case 20:
		return device.size
	case 24:
		return device.irq
	case 28:
		return device.lines
	}
	return 0
}

func (m *Machine) timerRead(base, offset uint32) uint32 {
	latch := &m.timerLatch
	if base == rtcBase {
		latch = &m.rtcLatch
	}
	if offset == 0 {
		*latch = m.clock
		if base == rtcBase {
			*latch = uint64(m.now().UnixNano())
		}
		return uint32(*latch)
	}
	if offset == 4 {
		return uint32(*latch >> 32)
	}
	return 0
}

func (m *Machine) timerWrite(base, offset, value uint32) {
	if base == rtcBase {
		if offset == 0x10 {
			m.irq(10, false)
		}
		return
	}
	switch offset {
	case 8:
		m.alarm = m.alarm&0xffffffff00000000 | uint64(value)
		m.alarmArmed = m.alarm > m.clock
		if !m.alarmArmed {
			m.irq(3, true)
		}
	case 0xc:
		m.alarm = m.alarm&0xffffffff | uint64(value)<<32
	case 0x14:
		m.alarmArmed = false
		m.irq(3, false)
	case 0x10:
		m.irq(3, false)
	}
}

func (m *Machine) fillTTY() {
	if len(m.ttyInput) == 0 && m.tty.HasInput() {
		var b [4096]byte
		n, _ := m.tty.ReadAvailable(b[:])
		m.ttyInput = append(m.ttyInput[:0], b[:n]...)
	}
	m.irq(4, m.ttyEnabled && len(m.ttyInput) != 0)
}

func (m *Machine) ttyWrite(offset, value uint32) error {
	switch offset {
	case 0:
		_, err := m.tty.WriteAvailable([]byte{byte(value)})
		return err
	case 8:
		switch value {
		case 0, 1:
			m.ttyEnabled = value == 1
			m.fillTTY()
		case 2:
			if m.ttyLength > 1<<20 {
				return fmt.Errorf("ARM Goldfish: TTY transmit exceeds maximum")
			}
			p := make([]byte, m.ttyLength)
			if err := m.CPU.DMA(m.ttyPointer, p, false); err != nil {
				return err
			}
			_, err := m.tty.WriteAvailable(p)
			return err
		case 3:
			m.fillTTY()
			n := min(int(m.ttyLength), len(m.ttyInput))
			if err := m.CPU.DMA(m.ttyPointer, m.ttyInput[:n], true); err != nil {
				return err
			}
			m.ttyInput = m.ttyInput[n:]
			m.fillTTY()
		}
	case 0x10:
		m.ttyPointer = value
	case 0x14:
		m.ttyLength = value
	}
	return nil
}
