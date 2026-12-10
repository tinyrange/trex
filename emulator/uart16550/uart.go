package uart16550

import (
	"encoding/binary"
	"time"
)

const CapacityBytes = 65536

// UART models a 16550A with a 16-byte receive FIFO. The caller supplies
// emulated time for the four-character receive timeout.
type UART struct {
	DLL, DLM, IER, fcr, LCR, MCR, scratch byte
	rx                                    [16]byte
	rxHead, RXCount                       int
	Overrun, Timeout, THRE, IRQ           bool
	Modem, delta                          byte
	rxDeadline                            time.Time
	TX                                    []byte
	Attached                              bool
	IRQWithoutOUT2                        bool // Discrete boards can connect the interrupt output directly.
	SetIRQ                                func(uint32, bool) error
}

func (u *UART) Capacity() int {
	if u.fcr&1 != 0 {
		return 16
	}
	return 1
}

// THRE permits a driver to write the entire hardware FIFO without another
// status read. Reserve that burst when the host channel is backpressured.
func (u *UART) transmitterReady() bool {
	return len(u.TX) <= CapacityBytes-u.Capacity()
}

func (u *UART) trigger() int {
	if u.fcr&1 == 0 {
		return 1
	}
	return [4]int{1, 4, 8, 14}[u.fcr>>6]
}
func (u *UART) receiverTimeout() time.Duration {
	bits := 1 + int(u.LCR&3) + 5 + 1
	if u.LCR&8 != 0 {
		bits++
	}
	if u.LCR&4 != 0 {
		bits++
	}
	divisor := max(1, int(u.DLL)|int(u.DLM)<<8)
	return time.Second * time.Duration(4*bits*divisor) / 115200
}
func (u *UART) Receive(value byte, now time.Time) {
	if u.RXCount == u.Capacity() {
		u.Overrun = true
		return
	}
	u.rx[(u.rxHead+u.RXCount)%len(u.rx)] = value
	u.RXCount++
	u.Timeout = false
	u.rxDeadline = now.Add(u.receiverTimeout())
}
func (u *UART) Cause() byte {
	switch {
	case u.IER&4 != 0 && u.Overrun:
		return 6
	case u.IER&1 != 0 && u.RXCount >= u.trigger():
		return 4
	case u.IER&1 != 0 && u.RXCount != 0 && u.Timeout:
		return 12
	case u.IER&2 != 0 && u.THRE && u.transmitterReady():
		return 2
	case u.IER&8 != 0 && u.delta != 0:
		return 0
	default:
		return 1
	}
}
func (u *UART) interruptConnected() bool { return u.IRQWithoutOUT2 || u.MCR&8 != 0 }

func (u *UART) SyncIRQ() error {
	level := u.interruptConnected() && u.Cause() != 1
	if level != u.IRQ {
		if u.SetIRQ != nil {
			if err := u.SetIRQ(4, level); err != nil {
				return err
			}
		}
		u.IRQ = level
	}
	return nil
}
func (u *UART) Poll(now time.Time) error {
	if u.RXCount != 0 && !u.rxDeadline.IsZero() && !now.Before(u.rxDeadline) {
		u.Timeout = true
	}
	return u.SyncIRQ()
}
func (u *UART) Deadline() time.Time {
	if u.interruptConnected() && u.IER&1 != 0 && u.RXCount > 0 && u.RXCount < u.trigger() && !u.Timeout && !u.IRQ {
		return u.rxDeadline
	}
	return time.Time{}
}
func (u *UART) Read(reg int, now time.Time) (byte, error) {
	var value byte
	switch reg {
	case 0:
		if u.LCR&0x80 != 0 {
			return u.DLL, nil
		}
		if u.RXCount != 0 {
			value = u.rx[u.rxHead]
			u.rxHead = (u.rxHead + 1) % len(u.rx)
			u.RXCount--
		}
		u.Timeout = false
		u.rxDeadline = now.Add(u.receiverTimeout())
	case 1:
		if u.LCR&0x80 != 0 {
			return u.DLM, nil
		}
		value = u.IER
	case 2:
		value = u.Cause()
		if value == 2 {
			u.THRE = false
		}
		if u.fcr&1 != 0 {
			value |= 0xc0
		}
	case 3:
		value = u.LCR
	case 4:
		value = u.MCR
	case 5:
		if u.transmitterReady() {
			value = 0x60
		}
		if u.RXCount != 0 {
			value |= 1
		}
		if u.Overrun {
			value |= 2
			u.Overrun = false
		}
	case 6:
		value = u.Modem | u.delta
		u.delta = 0
	case 7:
		value = u.scratch
	}
	return value, u.SyncIRQ()
}
func (u *UART) Write(reg int, value byte, now time.Time, console func(byte)) error {
	switch reg {
	case 0:
		if u.LCR&0x80 != 0 {
			u.DLL = value
			return nil
		}
		u.THRE = false
		if err := u.SyncIRQ(); err != nil {
			return err
		}
		if u.MCR&0x10 != 0 {
			u.Receive(value, now)
		} else {
			if u.Attached {
				if len(u.TX) == CapacityBytes {
					// A write to a full transmitter loses the byte on the wire.
					// It must not terminate the machine.
					u.THRE = true
					return u.SyncIRQ()
				}
				u.TX = append(u.TX, value)
			}
			if console != nil {
				console(value)
			}
		}
		u.THRE = true
	case 1:
		if u.LCR&0x80 != 0 {
			u.DLM = value
			return nil
		}
		if u.IER&2 == 0 && value&2 != 0 {
			u.THRE = true
		}
		u.IER = value & 15
	case 2:
		if (u.fcr^value)&1 != 0 || value&2 != 0 {
			u.rxHead, u.RXCount = 0, 0
			u.Timeout, u.Overrun = false, false
			u.rxDeadline = time.Time{}
		}
		if value&4 != 0 {
			u.THRE = true
		}
		u.fcr = value & 0xc9
	case 3:
		u.LCR = value
	case 4:
		u.MCR = value & 31
		Modem := byte(0xb0)
		if u.MCR&0x10 != 0 {
			Modem = (u.MCR&2)<<3 | (u.MCR&1)<<5 | (u.MCR&4)<<4 | (u.MCR&8)<<4
		}
		changed := Modem ^ u.Modem
		u.delta |= changed >> 4 & 0xb
		if u.Modem&0x40 != 0 && Modem&0x40 == 0 {
			u.delta |= 4
		}
		u.Modem = Modem
	case 7:
		u.scratch = value
	}
	return u.SyncIRQ()
}

// StateBytes encodes the guest-visible register, FIFO and timing state.
func (u *UART) StateBytes() []byte {
	b := []byte{u.DLL, u.DLM, u.IER, u.fcr, u.LCR, u.MCR, u.scratch, u.Modem, u.delta, byte(u.rxHead), byte(u.RXCount)}
	for _, flag := range []bool{u.Overrun, u.Timeout, u.THRE, u.IRQ, u.Attached, u.IRQWithoutOUT2} {
		if flag {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	b = append(b, u.rx[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(u.rxDeadline.UnixNano()))
	return append(b, u.TX...)
}
