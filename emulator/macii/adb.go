package macii

import "github.com/tinyrange/trex/emulator/via6522"

// The VIA clock is approximately 783 kHz. The modem repeats an idle Talk
// command after 11 ms (Guide to the Macintosh Family Hardware, chapter 8).
const adbPollTicks = 8613

// adb models the Mac II's VIA-facing ADB modem and the registers of its
// keyboard and mouse. The modem completes one byte per ST0/ST1 transition.
type adb struct {
	state            byte
	delay            uint16
	command          byte
	reply            [2]byte
	replyLen, cursor byte
	listen           [2]byte
	listenLen        byte
	keyboard, mouse  byte
	leds             byte
	asserted         bool
	replyPending     bool
	idleTicks        uint16
}

func (a *adb) reset() {
	*a = adb{state: 3, keyboard: 2, mouse: 3}
}

func (a *adb) setState(state byte) {
	if a.state == state {
		return
	}
	a.state = state
	a.idleTicks = 0
	a.delay = 0
	if state != 3 || a.replyPending {
		// Byte exchanges between the modem and VIA take eight clocks.
		// Starting a bus command, or waiting for its first reply, also
		// includes the 100 µs bit periods on the ADB cable.
		a.delay = 8
		if state == 0 || a.replyPending {
			a.delay += 626
		}
	}
}

func (a *adb) tick(v *via6522.VIA) {
	out, outbound := v.ShiftOutput()
	if a.delay == 0 {
		// In idle the transceiver repeats the last Talk Register 0.
		// Even an empty reply clocks the timeout byte into the VIA.
		if a.state != 3 || a.command&15 != 12 || outbound {
			return
		}
		a.idleTicks++
		if a.idleTicks < adbPollTicks {
			return
		}
		a.idleTicks, a.cursor, a.replyLen = 0, 0, 0
		a.prepareReply()
	} else {
		a.delay--
		if a.delay != 0 {
			return
		}
	}
	if a.state == 0 && outbound {
		a.command, a.cursor, a.replyLen, a.listenLen = out, 0, 0, 0
		a.prepareReply()
		a.replyPending = out&0x0c == 0x0c
	} else if outbound && a.command&0x0c == 8 && a.listenLen < 2 {
		a.listen[a.listenLen] = out
		a.listenLen++
		if a.listenLen == 2 {
			a.finishListen()
		}
	}
	data := byte(0xff)
	a.asserted = false
	if !outbound {
		a.replyPending = false
		if a.cursor < a.replyLen {
			data = a.reply[a.cursor]
			a.asserted = a.state == 3
			a.cursor++
		} else if a.command&0x0c == 0x0c && a.state != 3 && a.cursor <= 2 {
			// An empty Talk starts with a timeout indication on EVEN.
			// The following ODD byte has no service request. The final
			// EVEN byte signals end of packet, as it does for real data.
			a.asserted = a.cursor != 1
			a.cursor++
		}
	}
	v.CompleteShift(data)
}

func (a *adb) prepareReply() {
	command := a.command
	if command == 0 {
		a.keyboard, a.mouse, a.leds = 2, 3, 0
		return
	}
	if command&0x0c != 0x0c {
		return
	}
	addr := command >> 4
	if addr != a.keyboard && addr != a.mouse {
		return
	}
	switch command & 3 {
	case 2:
		if addr == a.keyboard {
			a.reply, a.replyLen = [2]byte{0xff, 0xf8 | a.leds}, 2
		}
	case 3:
		a.reply, a.replyLen = [2]byte{0x60 | addr, 1}, 2
	}
}

func (a *adb) finishListen() {
	addr := a.command >> 4
	switch a.command & 3 {
	case 2:
		if addr == a.keyboard {
			a.leds = a.listen[1] & 7
		}
	case 3:
		if a.listen[1] != 0xfe {
			return
		}
		if addr == a.keyboard {
			a.keyboard = a.listen[0] & 15
		} else if addr == a.mouse {
			a.mouse = a.listen[0] & 15
		}
	}
}

func (a *adb) requestLine() byte {
	if a.asserted {
		return 0
	}
	return 8
}
