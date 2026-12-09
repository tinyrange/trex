// Package pic1654 models the General Instrument PIC1654S microcontroller.
package pic1654

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	programMask = 0x1ff
	carry       = 1
	digitCarry  = 2
	zero        = 4
)

// Core has a 512-word program ROM, two-level return stack, 25 bytes of
// general-purpose RAM, two open-drain I/O ports and an external counter.
type Core struct {
	program [512]uint16
	pc      uint16
	stack   [2]uint16
	file    [32]byte
	w       byte
	idle    bool
	timerIn bool
	inhibit byte
}

func New(rom storage.Reader) (*Core, error) {
	if rom == nil || rom.Size() != 1024 {
		return nil, fmt.Errorf("pic1654: expected 512 little-endian program words")
	}
	var data [1024]byte
	if _, err := io.ReadFull(io.NewSectionReader(rom, 0, rom.Size()), data[:]); err != nil {
		return nil, err
	}
	p := &Core{}
	for i := range p.program {
		word := binary.LittleEndian.Uint16(data[i*2:])
		if word > 0xfff {
			return nil, fmt.Errorf("pic1654: invalid instruction word at %#x", i)
		}
		p.program[i] = word
	}
	p.Reset()
	return p, nil
}

func (p *Core) Reset() {
	p.pc = programMask
	p.file[3] |= 0xf8
	p.idle = false
	p.inhibit = 0
}

func (p *Core) PC() uint16 { return p.pc }

// Ports returns the two open-drain output latches. A set bit releases a pin.
func (p *Core) Ports() (a, b byte) { return p.file[5], p.file[6] }

func (p *Core) read(reg, inA, inB byte) byte {
	if reg == 0 {
		reg = p.file[4] & 31
	}
	switch reg {
	case 0:
		return 0
	case 2:
		return byte(p.pc)
	case 3:
		return p.file[3] | 0xf8
	case 4:
		return p.file[4] | 0xe0
	case 5:
		return p.file[5] & inA
	case 6:
		return p.file[6] & inB
	default:
		return p.file[reg]
	}
}

func (p *Core) store(reg, data byte) {
	if reg == 0 {
		reg = p.file[4] & 31
	}
	switch reg {
	case 0:
	case 1:
		p.file[reg] = data
		p.inhibit = 2
	case 2:
		p.pc = uint16(data)
		p.idle = true
	case 3:
		p.file[reg] = data & 7
	case 4:
		p.file[reg] = data & 31
	default:
		p.file[reg] = data
	}
}

func (p *Core) flag(mask byte, set bool) {
	p.file[3] &^= mask
	if set {
		p.file[3] |= mask
	}
}

func (p *Core) skip() { p.pc = (p.pc + 1) & programMask; p.idle = true }

// Tick advances one oscillator/8 cycle. Unconnected input pins should be high.
// An instruction that redirects the program counter occupies a second cycle.
func (p *Core) Tick(inA, inB byte, timerIn bool) {
	if p.inhibit != 0 {
		p.inhibit--
	} else if p.timerIn && !timerIn {
		p.file[1]++
	}
	p.timerIn = timerIn
	if p.idle {
		p.idle = false
		return
	}
	op := p.program[p.pc]
	p.pc = (p.pc + 1) & programMask
	switch op >> 8 {
	case 4, 5, 6, 7:
		reg := byte(op & 31)
		bit := byte(1 << ((op >> 5) & 7))
		value := p.read(reg, inA, inB)
		switch op >> 8 {
		case 4: // BCF
			p.store(reg, value&^bit)
		case 5: // BSF
			p.store(reg, value|bit)
		case 6: // BTFSC
			if value&bit == 0 {
				p.skip()
			}
		case 7: // BTFSS
			if value&bit != 0 {
				p.skip()
			}
		}
	case 8: // RETLW
		p.w = byte(op)
		p.pc, p.stack[1] = p.stack[1], p.stack[0]
		p.idle = true
	case 9: // CALL
		p.stack[0], p.stack[1] = p.stack[1], p.pc
		p.pc, p.idle = uint16(byte(op)), true
	case 10, 11: // GOTO
		p.pc, p.idle = op&programMask, true
	case 12: // MOVLW
		p.w = byte(op)
	case 13: // IORLW
		p.w |= byte(op)
		p.flag(zero, p.w == 0)
	case 14: // ANDLW
		p.w &= byte(op)
		p.flag(zero, p.w == 0)
	case 15: // XORLW
		p.w ^= byte(op)
		p.flag(zero, p.w == 0)
	default:
		p.byteInstruction(op, inA, inB)
	}
}

func (p *Core) byteInstruction(op uint16, inA, inB byte) {
	reg := byte(op & 31)
	if op < 0x40 {
		if op&0x20 != 0 { // MOVWF
			p.store(reg, p.w)
		}
		return // NOP and reserved encodings
	}
	f, w := p.read(reg, inA, inB), p.w
	var value, flagMask, flags byte
	switch op & 0xfc0 {
	case 0x040: // CLRW or CLRF
		flagMask = zero
	case 0x080: // SUBWF
		value, flagMask = f-w, zero|carry|digitCarry
		if f >= w {
			flags |= carry
		}
		if f&15 >= w&15 {
			flags |= digitCarry
		}
	case 0x0c0: // DECF
		value, flagMask = f-1, zero
	case 0x100: // IORWF
		value, flagMask = f|w, zero
	case 0x140: // ANDWF
		value, flagMask = f&w, zero
	case 0x180: // XORWF
		value, flagMask = f^w, zero
	case 0x1c0: // ADDWF
		value, flagMask = f+w, zero|carry|digitCarry
		if value < f {
			flags |= carry
		}
		if (f&15)+(w&15) > 15 {
			flags |= digitCarry
		}
	case 0x200: // MOVF
		value, flagMask = f, zero
	case 0x240: // COMF
		value, flagMask = ^f, zero
	case 0x280: // INCF
		value, flagMask = f+1, zero
	case 0x2c0: // DECFSZ
		value = f - 1
	case 0x300: // RRF
		value, flagMask, flags = f>>1|(p.file[3]&carry)<<7, carry, f&carry
	case 0x340: // RLF
		value, flagMask, flags = f<<1|p.file[3]&carry, carry, f>>7
	case 0x380: // SWAPF
		value = f<<4 | f>>4
	case 0x3c0: // INCFSZ
		value = f + 1
	}
	if value == 0 && flagMask&zero != 0 {
		flags |= zero
	}
	if op&0x20 == 0 {
		p.w = value
	} else {
		p.store(reg, value)
	}
	p.file[3] = p.file[3]&^flagMask | flags
	if value == 0 && (op&0xfc0 == 0x2c0 || op&0xfc0 == 0x3c0) {
		p.skip()
	}
}
