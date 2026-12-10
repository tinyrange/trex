// Package pl011 implements a PrimeCell UART from ARM DDI 0183G.
// It uses portable byte input and a transmit callback, without host terminals.
package pl011

import "fmt"

const (
	rxIRQ         = 1 << 4
	txIRQ         = 1 << 5
	rxTimeoutIRQ  = 1 << 6
	supportedIRQs = rxIRQ | txIRQ | rxTimeoutIRQ
)

type UART struct {
	Base                                   uint64
	Transmit                               func(byte) error
	IRQ                                    func(bool) error
	interruptMask, pending                 uint32
	rxIdleFrom                             uint64
	rxTiming, irqLevel                     bool
	control, line, integer, fraction, ifls uint32
	rx                                     []byte
}

func New(base uint64, transmit func(byte) error) *UART {
	return &UART{Base: base, Transmit: transmit, control: 0x300, ifls: 0x12}
}
func (u *UART) Contains(address uint64, size int) bool {
	return address >= u.Base && address-u.Base < 0x1000 && (size == 1 || size == 2 || size == 4) && address%uint64(size) == 0 && (address-u.Base)%4 == 0
}
func (u *UART) free() int { return 32 - len(u.rx) }

// InputCapacity is the space available to an external sender.
func (u *UART) InputCapacity() int {
	if u.control&0x80 != 0 {
		return 0
	}
	return u.free()
}

func (u *UART) Receive(b []byte) error {
	if len(b) > u.free() {
		return fmt.Errorf("pl011: receive FIFO full")
	}
	u.rx = append(u.rx, b...)
	if len(b) != 0 {
		u.rxTiming = false
		u.pending &^= rxTimeoutIRQ
	}
	return u.syncIRQ()
}
func (u *UART) rawInterrupts() uint32 {
	flags := u.pending
	threshold := 1
	if u.line&0x10 != 0 {
		threshold = [8]int{4, 8, 16, 24, 28, 16, 16, 16}[u.ifls>>3&7]
	}
	if len(u.rx) >= threshold {
		flags |= rxIRQ
	}
	return flags
}

func (u *UART) syncIRQ() error {
	level := u.rawInterrupts()&u.interruptMask != 0
	if u.IRQ == nil || level == u.irqLevel {
		return nil
	}
	if err := u.IRQ(level); err != nil {
		return err
	}
	u.irqLevel = level
	return nil
}

// Poll advances the receiver idle timer using the guest architectural counter.
// The board supplies the frequency of the UART's reference clock.
func (u *UART) Poll(ticks, counterHz uint64, clockHz uint32) error {
	if len(u.rx) == 0 || u.interruptMask&rxTimeoutIRQ == 0 {
		return nil
	}
	if !u.rxTiming {
		u.rxIdleFrom = ticks
		u.rxTiming = true
		return nil
	}
	// PL011 raises RT after 32 bit periods. The divisor is IBRD + FBRD/64
	// and the reference clock is oversampled sixteen times.
	divisor := max(uint64(64), uint64(u.integer)*64+uint64(u.fraction))
	delay := (8*divisor*counterHz + uint64(clockHz) - 1) / uint64(clockHz)
	if ticks-u.rxIdleFrom >= delay {
		u.pending |= rxTimeoutIRQ
	}
	return u.syncIRQ()
}

func (u *UART) Read(address uint64, size int) (uint64, error) {
	if !u.Contains(address, size) {
		return 0, fmt.Errorf("pl011: invalid read")
	}
	var value uint32
	switch off := address - u.Base; off {
	case 0:
		if len(u.rx) > 0 {
			value = uint32(u.rx[0])
			u.rx = u.rx[1:]
			u.rxTiming = false
			u.pending &^= rxTimeoutIRQ
		}
	case 4:
	case 0x18:
		value = 0x80
		if len(u.rx) == 0 {
			value |= 0x10
		}
		if len(u.rx) == 32 {
			value |= 0x40
		}
	case 0x20:
	case 0x24:
		value = u.integer
	case 0x28:
		value = u.fraction
	case 0x2c:
		value = u.line
	case 0x30:
		value = u.control
	case 0x34:
		value = u.ifls
	case 0x38:
		value = u.interruptMask
	case 0x3c:
		value = u.rawInterrupts()
	case 0x40:
		value = u.rawInterrupts() & u.interruptMask
	case 0x48:
	case 0xfe0:
		value = 0x11
	case 0xfe4:
		value = 0x10
	case 0xfe8:
		value = 0x34
	case 0xfec:
	case 0xff0:
		value = 0x0d
	case 0xff4:
		value = 0xf0
	case 0xff8:
		value = 0x05
	case 0xffc:
		value = 0xb1
	default:
		return 0, fmt.Errorf("pl011: unsupported read at %#x", off)
	}
	return uint64(value) & (uint64(1)<<(size*8) - 1), u.syncIRQ()
}
func (u *UART) Write(address uint64, size int, value uint64) error {
	if !u.Contains(address, size) {
		return fmt.Errorf("pl011: invalid write")
	}
	switch off := address - u.Base; off {
	case 0:
		if u.control&0x101 != 0x101 {
			return nil
		}
		if u.control&0x80 != 0 {
			if u.free() == 0 {
				return nil
			}
			return u.Receive([]byte{byte(value)})
		}
		if u.Transmit != nil {
			if err := u.Transmit(byte(value)); err != nil {
				return err
			}
		}
		u.pending |= txIRQ
	case 4:
	case 0x44:
		u.pending &^= uint32(value)
		if value&rxTimeoutIRQ != 0 {
			u.rxTiming = false
		}
	case 0x20:
	case 0x24:
		u.integer = uint32(value) & 0xffff
	case 0x28:
		u.fraction = uint32(value) & 0x3f
	case 0x2c:
		u.line = uint32(value) & 0xff
	case 0x30:
		u.control = uint32(value) & 0xffff
	case 0x34:
		u.ifls = uint32(value) & 0x3f
	case 0x38:
		mask := uint32(value) & supportedIRQs
		if value != 0 && u.IRQ == nil {
			return fmt.Errorf("pl011: interrupts require a wired IRQ")
		}
		if mask&txIRQ != 0 && u.interruptMask&txIRQ == 0 {
			u.pending |= txIRQ
		}
		u.interruptMask = mask
	case 0x48:
		if value != 0 {
			return fmt.Errorf("pl011: DMA mode unsupported")
		}
	default:
		return fmt.Errorf("pl011: unsupported write at %#x", off)
	}
	return u.syncIRQ()
}
