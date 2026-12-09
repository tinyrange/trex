// Package adb models the Apple Desktop Bus keyboard and mouse cable.
package adb

const (
	// The cable is advanced at 460.8 kHz, the Macintosh II modem's cycle rate.
	bitClocks        = 46 // 100 µs
	oneLowClocks     = 16 // 35 µs
	zeroLowClocks    = 30 // 65 µs
	stopLowClocks    = 32 // 70 µs
	turnaroundClocks = 92 // 200 µs
	serviceClocks    = 115
	attentionClocks  = 207
	resetClocks      = 1152
)

// Bus exposes two common ADB peripherals on a single open-collector wire.
type Bus struct {
	hostHigh                 bool
	tick, edge               uint64
	serviceEnd               uint64
	transmitAt               uint64
	reply                    [2]byte
	command                  byte
	count                    byte
	listen                   bool
	word                     uint16
	keyboard, mouse          byte
	keyService, mouseService bool
	keys                     [32]byte
	keyCount                 int
	modifiers, leds          byte
	dx, dy                   int
	buttons, lastButtons     byte
	commands, replies        uint64
}

// Status reports complete cable commands and transmitted replies.
func (b *Bus) Status() (command byte, commands, replies uint64) {
	return b.command, b.commands, b.replies
}

func (b *Bus) Reset() {
	*b = Bus{hostHigh: true, keyboard: 2, mouse: 3, keyService: true, mouseService: true, modifiers: 0xff, leds: 7}
}

// Key injects a transition using the seven-bit ADB key number.
func (b *Bus) Key(code byte, down bool) bool {
	if b.keyCount == len(b.keys) || code >= 0x7f {
		return false
	}
	if !down {
		code |= 0x80
	}
	b.keys[b.keyCount] = code
	b.keyCount++
	var mask byte
	switch code & 0x7f {
	case 0x36, 0x3b, 0x3e: // Control
		mask = 0x08
	case 0x37: // Command
		mask = 0x01
	case 0x38, 0x3c: // Shift
		mask = 0x02
	case 0x39: // Caps lock
		mask = 0x10
	case 0x3a, 0x3d: // Option
		mask = 0x04
	}
	if down {
		b.modifiers &^= mask
	} else {
		b.modifiers |= mask
	}
	return true
}

// Mouse accumulates relative motion and the current two-button state.
func (b *Bus) Mouse(dx, dy int, buttons byte) {
	b.dx = max(-16384, min(16384, b.dx+dx))
	b.dy = max(-16384, min(16384, b.dy+dy))
	b.buttons = buttons & 3
}

func (b *Bus) mousePending() bool {
	return b.dx != 0 || b.dy != 0 || b.buttons != b.lastButtons
}

// Tick samples the host drive and returns the wired-AND cable level.
func (b *Bus) Tick(hostHigh bool) bool {
	b.tick++
	if hostHigh != b.hostHigh {
		duration := b.tick - b.edge
		b.edge, b.hostHigh = b.tick, hostHigh
		if hostHigh {
			b.receivePulse(duration)
		} else if !b.listen && b.count == 9 && b.serviceRequested() {
			b.serviceEnd = b.tick + serviceClocks
		}
	}
	if !hostHigh || b.tick < b.serviceEnd {
		return false
	}
	return b.responseHigh()
}

func (b *Bus) receivePulse(clocks uint64) {
	switch {
	case clocks >= resetClocks:
		b.Reset()
	case clocks >= attentionClocks:
		b.count, b.command, b.listen, b.transmitAt = 1, 0, false, 0
	case b.listen:
		b.receiveListen(clocks < 23)
	case b.count >= 1 && b.count <= 8:
		b.command <<= 1
		if clocks < 23 {
			b.command |= 1
		}
		b.count++
	case b.count == 9:
		b.count = 0
		b.finishCommand()
	}
}

func (b *Bus) serviceRequested() bool {
	address := b.command >> 4
	return (address != b.keyboard && b.keyService && b.keyCount != 0) ||
		(address != b.mouse && b.mouseService && b.mousePending())
}

func (b *Bus) finishCommand() {
	b.commands++
	address := b.command >> 4
	if b.command&15 == 0 {
		b.Reset()
		return
	}
	if address != b.keyboard && address != b.mouse {
		return
	}
	switch b.command & 15 {
	case 1: // Flush
		if address == b.keyboard {
			b.keyCount = 0
		} else {
			b.dx, b.dy, b.lastButtons = 0, 0, b.buttons
		}
	case 8, 9, 10, 11: // Listen
		b.listen, b.count, b.word = true, 0, 0
	case 12, 13, 14, 15: // Talk
		if reply, ok := b.talk(address, b.command&3); ok {
			b.reply = reply
			b.transmitAt = max(b.tick, b.serviceEnd) + turnaroundClocks
		}
	}
}

func (b *Bus) receiveListen(bit bool) {
	b.count++
	if b.count == 1 {
		// The first bit is the start bit and carries no payload.
		if !bit {
			b.listen, b.count = false, 0
		}
		return
	}
	if b.count <= 17 {
		b.word <<= 1
		if bit {
			b.word |= 1
		}
		return
	}
	b.listen, b.count = false, 0
	address, reg := b.command>>4, b.command&3
	if reg == 2 && address == b.keyboard {
		b.leds = byte(b.word) & 7
	}
	if reg != 3 {
		return
	}
	next, handler := byte(b.word>>8), byte(b.word)
	if handler != 0 && handler != 0xfe {
		return
	}
	if address == b.keyboard {
		b.keyboard = next & 15
		if handler == 0 {
			b.keyService = next&0x20 != 0
		}
	} else {
		b.mouse = next & 15
		if handler == 0 {
			b.mouseService = next&0x20 != 0
		}
	}
}

func (b *Bus) talk(address, reg byte) ([2]byte, bool) {
	switch {
	case reg == 3:
		response := 0x40 | address
		if address == b.keyboard && b.keyService || address == b.mouse && b.mouseService {
			response |= 0x20
		}
		return [2]byte{response, 1}, true
	case address == b.keyboard && reg == 2:
		return [2]byte{b.modifiers, 0xf8 | b.leds}, true
	case address == b.keyboard && reg == 0 && b.keyCount != 0:
		report := [2]byte{0xff, b.keys[0]}
		number := min(b.keyCount, 2)
		if number == 2 {
			report[0] = b.keys[1]
		}
		b.keyCount -= number
		copy(b.keys[:], b.keys[number:number+b.keyCount])
		return report, true
	case address == b.mouse && reg == 0 && b.mousePending():
		dx, dy := max(-64, min(63, b.dx)), max(-64, min(63, b.dy))
		b.dx, b.dy, b.lastButtons = b.dx-dx, b.dy-dy, b.buttons
		horizontal := byte(dx)&0x7f | (^b.buttons&2)<<6
		vertical := byte(dy)&0x7f | (^b.buttons&1)<<7
		return [2]byte{vertical, horizontal}, true
	default:
		return [2]byte{}, false
	}
}

func (b *Bus) responseHigh() bool {
	if b.transmitAt == 0 || b.tick < b.transmitAt {
		return true
	}
	elapsed := b.tick - b.transmitAt
	bit, phase := elapsed/bitClocks, elapsed%bitClocks
	switch {
	case bit == 0:
		return phase >= oneLowClocks // Start bit.
	case bit <= 16:
		dataBit := bit - 1
		if b.reply[dataBit/8]&(0x80>>(dataBit%8)) != 0 {
			return phase >= oneLowClocks
		}
		return phase >= zeroLowClocks
	case bit == 17:
		return phase >= stopLowClocks
	default:
		b.transmitAt = 0
		b.replies++
		return true
	}
}
