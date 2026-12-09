package macii

import (
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

// PRAM returns a copy of the battery-backed parameter RAM.
func (b *Bus) PRAM() [256]byte { return b.rtc.pram }

// LoadPRAM loads an image of the battery-backed parameter RAM at power-on.
func (b *Bus) LoadPRAM(data storage.Reader) error {
	if data.Size() != int64(len(b.rtc.pram)) {
		return fmt.Errorf("macii: expected 256 bytes of PRAM")
	}
	var pram [256]byte
	if _, err := io.ReadFull(io.NewSectionReader(data, 0, data.Size()), pram[:]); err != nil {
		return err
	}
	b.rtc.pram = pram
	return nil
}

// rtc models the serial pins and battery-backed state of the Apple 343-0042-B.
type rtc struct {
	pram                                  [256]byte
	seconds                               uint32
	pins, input, bits, output, outputBits byte
	dataOut, command, address             byte
	stage                                 byte
	protected                             bool
}

const (
	rtcCommand byte = iota
	rtcExtAddress
	rtcWrite
	rtcExtWrite
	rtcDone
)

func (r *rtc) resetPins() {
	r.pins, r.input, r.bits, r.outputBits, r.dataOut, r.stage = 7, 0, 0, 0, 0, rtcCommand
}

func (r *rtc) drive(pins byte) {
	previous := r.pins
	r.pins = pins
	if pins&4 != previous&4 {
		r.input, r.bits, r.outputBits, r.dataOut, r.stage = 0, 0, 0, 0, rtcCommand
	}
	if pins&6 != 0 || previous&2 == 0 {
		return
	}
	if r.outputBits != 0 {
		r.outputBits--
		r.dataOut = (r.output >> r.outputBits) & 1
		return
	}
	if r.stage == rtcDone {
		return
	}
	r.input = r.input<<1 | pins&1
	r.bits++
	if r.bits == 8 {
		data := r.input
		r.bits, r.input = 0, 0
		r.receive(data)
	}
}

func (r *rtc) send(value byte) {
	r.output, r.outputBits, r.stage = value, 8, rtcDone
}

func (r *rtc) receive(data byte) {
	switch r.stage {
	case rtcCommand:
		r.command = data
		r.address = (data >> 2) & 31
		switch {
		case data&0x78 == 0x38:
			r.stage = rtcExtAddress
		case data&0x80 != 0:
			switch {
			case r.address < 8:
				r.send(byte(r.seconds >> (8 * (r.address & 3))))
			case r.address < 12 || r.address >= 16:
				r.send(r.pram[r.address])
			default:
				r.send(0)
			}
		default:
			r.stage = rtcWrite
		}
	case rtcExtAddress:
		r.address = (r.command&7)<<5 | (data>>2)&31
		if r.command&0x80 != 0 {
			r.send(r.pram[r.address])
		} else {
			r.stage = rtcExtWrite
		}
	case rtcWrite:
		r.stage = rtcDone
		switch {
		case r.address == 13:
			r.protected = data&0x80 != 0
		case r.protected:
		case r.address < 8:
			shift := 8 * (r.address & 3)
			r.seconds = r.seconds&^(0xff<<shift) | uint32(data)<<shift
		case r.address < 12 || r.address >= 16:
			r.pram[r.address] = data
		}
	case rtcExtWrite:
		r.stage = rtcDone
		if !r.protected {
			r.pram[r.address] = data
		}
	}
}
