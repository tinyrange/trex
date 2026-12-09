// Package via6522 models the register interface of the 6522 Versatile
// Interface Adapter. The caller supplies input pins and advances its clock.
package via6522

type VIA struct {
	PortA, PortB                       byte
	DirectionA, DirectionB             byte
	control, peripheral, flags, enable byte
	t1, t1Latch, t2                    uint16
	t2Low, shift                       byte
	t1Armed, t2Armed                   bool
	externalBits                       byte
}

const (
	CA2 = 1 << iota
	CA1
	Shift
	CB2
	CB1
	Timer2
	Timer1
)

func (v *VIA) Interrupt() bool   { return v.flags&v.enable != 0 }
func (v *VIA) Signal(flags byte) { v.flags |= flags & 0x7f }

func (v *VIA) Read(register uint8, inputA, inputB byte) byte {
	switch register {
	case 0:
		v.flags &^= CB1
		if v.peripheral&0xa0 != 0x20 {
			v.flags &^= CB2
		}
		return v.PortB&v.DirectionB | inputB&^v.DirectionB
	case 1, 15:
		if register == 1 {
			v.flags &^= CA1
			if v.peripheral&0x0a != 2 {
				v.flags &^= CA2
			}
		}
		return v.PortA&v.DirectionA | inputA&^v.DirectionA
	case 2:
		return v.DirectionB
	case 3:
		return v.DirectionA
	case 4:
		v.flags &^= Timer1
		return byte(v.t1)
	case 5:
		return byte(v.t1 >> 8)
	case 6:
		return byte(v.t1Latch)
	case 7:
		return byte(v.t1Latch >> 8)
	case 8:
		v.flags &^= Timer2
		return byte(v.t2)
	case 9:
		return byte(v.t2 >> 8)
	case 10:
		v.flags &^= Shift
		v.externalBits = 0
		return v.shift
	case 11:
		return v.control
	case 12:
		return v.peripheral
	case 13:
		if v.Interrupt() {
			return v.flags | 0x80
		}
		return v.flags
	case 14:
		return v.enable | 0x80
	}
	return 0
}

func (v *VIA) Write(register uint8, data byte) {
	switch register {
	case 0:
		v.Read(register, 0, 0)
		v.PortB = data
	case 1, 15:
		v.Read(register, 0, 0)
		v.PortA = data
	case 2:
		v.DirectionB = data
	case 3:
		v.DirectionA = data
	case 4, 6:
		v.t1Latch = v.t1Latch&0xff00 | uint16(data)
	case 5, 7:
		v.t1Latch = v.t1Latch&0x00ff | uint16(data)<<8
		v.flags &^= Timer1
		if register == 5 {
			v.t1, v.t1Armed = v.t1Latch, true
		}
	case 8:
		v.t2Low = data
	case 9:
		v.t2, v.t2Armed = uint16(data)<<8|uint16(v.t2Low), true
		v.flags &^= Timer2
	case 10:
		v.shift = data
		v.flags &^= Shift
		v.externalBits = 0
	case 11:
		v.control = data
	case 12:
		v.peripheral = data
	case 13:
		v.flags &^= data & 0x7f
	case 14:
		if data&0x80 != 0 {
			v.enable |= data & 0x7f
		} else {
			v.enable &^= data
		}
	}
}

// Tick advances the phi2 timer clock. T2 pulse-counting and shift-register
// serial activity use external edges and are not advanced by this clock.
func (v *VIA) Tick() {
	v.t1--
	if v.t1 == 0xffff && v.t1Armed {
		v.flags |= Timer1
		v.t1Armed = v.control&0x40 != 0
		if v.t1Armed {
			v.t1 = v.t1Latch
		}
	}
	if v.control&0x20 == 0 {
		v.t2--
		if v.t2 == 0xffff && v.t2Armed {
			v.flags |= Timer2
			v.t2Armed = false
		}
	}
}

// ShiftOutput exposes the byte latched for a peripheral clocking CB1.
func (v *VIA) ShiftOutput() (byte, bool) {
	return v.shift, v.control&0x10 != 0
}

// CompleteShift delivers a byte clocked by a peripheral and latches the
// shift-register interrupt. In output mode the written latch is retained.
func (v *VIA) CompleteShift(data byte) {
	if v.control&0x10 == 0 {
		v.shift = data
	}
	v.Signal(Shift)
}

// ShiftEdge clocks the externally driven CB1 input and returns the current
// CB2 output bit when the VIA is transmitting. CB2 is sampled on rising
// edges in input mode and driven on falling edges in output mode.
func (v *VIA) ShiftEdge(rising, input bool) (output, driving bool) {
	if rising == (v.peripheral&0x10 != 0) {
		v.Signal(CB1)
	}
	mode := v.control & 0x1c
	switch {
	case mode == 0x0c && rising:
		v.shift <<= 1
		if input {
			v.shift |= 1
		}
	case mode == 0x1c && !rising:
		output, driving = v.shift&0x80 != 0, true
		v.shift = v.shift<<1 | v.shift>>7
	default:
		return false, false
	}
	v.externalBits = (v.externalBits + 1) & 7
	if v.externalBits == 0 {
		v.Signal(Shift)
	}
	return output, driving
}
