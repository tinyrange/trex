package rfe

import (
	"math/bits"
	"time"
)

// xAPIC registers are 32-bit values spaced 16 bytes apart. Each IRR/ISR
// bitmap contains one bit per vector, grouped into eight register windows.
type apicVectors [8]uint32

func (v *apicVectors) highest() int {
	for i := len(v) - 1; i >= 0; i-- {
		if v[i] != 0 {
			return i*32 + bits.Len32(v[i]) - 1
		}
	}
	return -1
}

type pcAPIC struct {
	id, logical, format, spurious, taskLow uint32
	irr, isr, trigger                      apicVectors
	lvt                                    [6]uint32
	icrHigh, icrLow, errors                uint32
	initial, divide                        uint32
	timerEnd                               time.Time

	ioID, selector uint32
	routes         [24]uint64
	levelPins      uint32
}

func (a *pcAPIC) reset() {
	a.format, a.spurious = 0xffffffff, 0xff
	for i := range a.lvt {
		a.lvt[i] = 1 << 16
	}
	for i := range a.routes {
		a.routes[i] = 1 << 16
	}
}

func (a *pcAPIC) priority(tpr uint32) uint32 {
	if vector := a.isr.highest(); vector >= 0 && uint32(vector)>>4 > tpr>>4 {
		return uint32(vector) & 0xf0
	}
	return tpr
}

func (a *pcAPIC) accept(vector uint32, level bool) {
	if a.spurious&0x100 == 0 || vector < 16 || vector > 255 {
		return
	}
	mask := uint32(1) << (vector & 31)
	a.irr[vector>>5] |= mask
	if level {
		a.trigger[vector>>5] |= mask
	} else {
		a.trigger[vector>>5] &^= mask
	}
}

func (a *pcAPIC) take(tpr uint32) (byte, bool) {
	vector := a.irr.highest()
	if vector < 0 || uint32(vector)>>4 <= a.priority(tpr)>>4 {
		return 0, false
	}
	mask := uint32(1) << (vector & 31)
	a.irr[vector>>5] &^= mask
	a.isr[vector>>5] |= mask
	return byte(vector), true
}

func (a *pcAPIC) eoi() {
	vector := a.isr.highest()
	if vector < 0 {
		return
	}
	mask := uint32(1) << (vector & 31)
	a.isr[vector>>5] &^= mask
	if a.trigger[vector>>5]&mask == 0 {
		return
	}
	a.trigger[vector>>5] &^= mask
	for i, route := range a.routes {
		if route&(1<<14) != 0 && byte(route) == byte(vector) {
			a.routes[i] &^= 1 << 14
		}
	}
}

// The timer runs from a 100 MHz APIC bus clock before the programmed divider.
func (a *pcAPIC) timerTick() time.Duration {
	encoding := (a.divide & 3) | (a.divide&8)>>1
	return 10 * time.Nanosecond * (1 << ((encoding + 1) & 7))
}

func (a *pcAPIC) serviceTimer(now time.Time) {
	if a.timerEnd.IsZero() || now.Before(a.timerEnd) {
		return
	}
	lvt := a.lvt[0]
	if lvt&(1<<16) == 0 {
		a.accept(lvt&255, false)
	}
	if lvt&(1<<17) == 0 || a.initial == 0 {
		a.timerEnd = time.Time{}
		return
	}
	period := time.Duration(a.initial) * a.timerTick()
	a.timerEnd = now.Add(period - now.Sub(a.timerEnd)%period)
}

func (a *pcAPIC) count(now time.Time) uint32 {
	if a.timerEnd.IsZero() || !now.Before(a.timerEnd) {
		return 0
	}
	tick := a.timerTick()
	return uint32((a.timerEnd.Sub(now) + tick - 1) / tick)
}

func (a *pcAPIC) matches(destination uint32, logical bool) bool {
	if destination == 255 {
		return true
	}
	if logical {
		return destination&(a.logical>>24) != 0
	}
	return destination == a.id>>24
}

func (a *pcAPIC) routePins(pins uint32) {
	for pins != 0 {
		pin := bits.TrailingZeros32(pins)
		pins &= pins - 1
		if pin >= len(a.routes) {
			continue
		}
		r := a.routes[pin]
		if r&(1<<16|1<<14) != 0 || (r>>8)&7 > 1 || byte(r) < 16 || !a.matches(uint32(r>>56), r&(1<<11) != 0) {
			continue
		}
		level := r&(1<<15) != 0
		if level {
			a.routes[pin] |= 1 << 14 // remote IRR until local EOI
		}
		a.accept(uint32(r)&255, level)
	}
}

func (a *pcAPIC) ioRegister(write bool, value uint32) uint32 {
	switch a.selector {
	case 0:
		if write {
			a.ioID = value & 0x0f000000
		}
		return a.ioID
	case 1:
		return 0x11 | uint32(len(a.routes)-1)<<16
	case 2:
		return a.ioID
	}
	if a.selector < 0x10 || a.selector >= 0x10+2*uint32(len(a.routes)) {
		return 0
	}
	pin := (a.selector - 0x10) / 2
	r := a.routes[pin]
	if a.selector&1 != 0 {
		if write {
			a.routes[pin] = uint64(value&0xff000000)<<32 | uint64(uint32(r))
		}
		return uint32(r >> 32)
	}
	if write {
		a.routes[pin] = r&(0xffffffff00000000|1<<14) | uint64(value&0x1afff)
		mask := uint32(1) << pin
		a.levelPins &^= mask
		if value&(1<<15) != 0 && value&(1<<16) == 0 {
			a.levelPins |= mask
		}
	}
	return uint32(r)
}

func (c *cpu) apicMMIO(address uint64, width int, write bool, value uint32) (uint32, bool) {
	if width != 4 || address&3 != 0 {
		return 0, false
	}
	a := &c.apic
	if address&^4095 == 0xfec00000 {
		switch address & 4095 {
		case 0:
			if write {
				a.selector = value & 255
			}
			return a.selector, true
		case 0x10:
			return a.ioRegister(write, value), true
		}
		return 0, true
	}
	base := c.system.MSR[0x1b]
	if base&(1<<11) == 0 || address&^4095 != base&^4095 || address&15 != 0 {
		return 0, false
	}
	reg := uint32(address&4095) >> 4
	tpr := uint32(c.system.CR[8]&15)<<4 | a.taskLow
	switch {
	case reg == 2:
		return a.id, true
	case reg == 3:
		return 0x50014, true
	case reg == 8:
		if write {
			c.system.CR[8] = uint64(value >> 4 & 15)
			a.taskLow = value & 15
		}
		return tpr, true
	case reg == 0xa:
		return a.priority(tpr), true
	case reg == 0xb:
		if write {
			a.eoi()
		}
		return 0, true
	case reg == 0xd:
		if write {
			a.logical = value & 0xff000000
		}
		return a.logical, true
	case reg == 0xe:
		if write {
			a.format = value | 0x0fffffff
		}
		return a.format, true
	case reg == 0xf:
		if write {
			a.spurious = value & 0x3ff
		}
		return a.spurious, true
	case reg >= 0x10 && reg < 0x18:
		return a.isr[reg-0x10], true
	case reg >= 0x18 && reg < 0x20:
		return a.trigger[reg-0x18], true
	case reg >= 0x20 && reg < 0x28:
		return a.irr[reg-0x20], true
	case reg == 0x28:
		if write {
			a.errors = 0
		}
		return a.errors, true
	case reg == 0x31:
		if write {
			a.icrHigh = value & 0xff000000
		}
		return a.icrHigh, true
	case reg == 0x30:
		if write {
			a.icrLow = value & 0xccfff
			short := value >> 18 & 3
			if value>>8&7 <= 1 && (short == 1 || short == 2 || short == 0 && a.matches(a.icrHigh>>24, value&(1<<11) != 0)) {
				a.accept(value&255, false)
			}
		}
		return a.icrLow, true
	case reg >= 0x32 && reg <= 0x37:
		if write {
			a.lvt[reg-0x32] = value
		}
		return a.lvt[reg-0x32], true
	case reg == 0x38:
		if write {
			a.initial = value
			a.timerEnd = time.Time{}
			if value != 0 {
				a.timerEnd = time.Now().Add(time.Duration(value) * a.timerTick())
			}
		}
		return a.initial, true
	case reg == 0x39:
		now := time.Now()
		a.serviceTimer(now)
		return a.count(now), true
	case reg == 0x3e:
		if write {
			now := time.Now()
			a.serviceTimer(now)
			count := a.count(now)
			a.divide = value & 0xb
			if count != 0 {
				a.timerEnd = now.Add(time.Duration(count) * a.timerTick())
			}
		}
		return a.divide, true
	}
	return 0, true
}
