package sun2

import (
	"encoding/binary"
	"fmt"
)

// Counter 2 of the Am9513 supplies the Sun-2 level-five hardclock. In the
// periodic mode used by SunOS its source is the 4.9152 MHz input divided by 16.
const timerBase = 0xee0000

type hardclock struct {
	selected       byte
	mode, load     uint16
	remaining      uint32
	pending, armed bool
}

func (t *hardclock) period() uint32 {
	count := uint32(t.load)
	if count == 0 {
		count = 65536
	}
	return 16 * count
}

func (t *hardclock) write(command bool, data []byte) error {
	word := binary.BigEndian.Uint16(data)
	if command {
		switch byte(word) {
		case 0x02, 0x0a:
			t.selected = byte(word)
		case 0x22:
			if t.mode != 0xc22 {
				return fmt.Errorf("sun2: unsupported counter 2 mode %#x", t.mode)
			}
			t.armed = true
			t.remaining = t.period()
		case 0xe2:
			t.pending = false
		case 0xff:
			*t = hardclock{}
		default:
			return fmt.Errorf("sun2: unsupported timer command %#x", word)
		}
		return nil
	}
	switch t.selected {
	case 2:
		t.mode = word
	case 0xa:
		t.load = word
	default:
		return fmt.Errorf("sun2: no timer data register selected")
	}
	return nil
}

func (t *hardclock) advance(ticks uint32) {
	if !t.armed {
		return
	}
	if ticks < t.remaining {
		t.remaining -= ticks
		return
	}
	t.pending = true
	t.remaining = t.period() - (ticks-t.remaining)%t.period()
}

// InstructionBoundary advances deterministic board time and samples interrupt
// lines. One instruction represents one external timer input tick.
func (b *Bus) InstructionBoundary() uint8 {
	b.timer.advance(1)
	if b.mmu.enable&0x40 == 0 {
		return 0
	}
	if b.serial.Interrupt() {
		return 6
	}
	if b.timer.pending {
		return 5
	}
	if b.mmu.enable&8 != 0 {
		return 3
	}
	if b.mmu.enable&4 != 0 || b.adapter != nil && b.adapter.Interrupt() {
		return 2
	}
	if b.mmu.enable&2 != 0 {
		return 1
	}
	return 0
}
