package macii

import (
	"encoding/binary"
	"fmt"
	"image"
)

const dafbRAMSize = 2 << 20

const (
	dafbSense       = 0x01c
	dafbSCSI        = 0x024
	dafbVersion     = 0x02c
	swatchMode      = 0x100
	swatchIRQEnable = 0x104
	swatchIRQ       = 0x108
	swatchCursorAck = 0x10c
	swatchVBLAck    = 0x114
	swatchCursor    = 0x118
	swatchHActive   = 0x140
	swatchHFront    = 0x144
	swatchHTotal    = 0x148
	swatchVActive   = 0x15c
	swatchVFront    = 0x160
	swatchVTotal    = 0x164
	dafbPalette     = 0x200
	dafbColor       = 0x210
	dafbPixelBus    = 0x220
)

// dafb is the Quadra's built-in Direct Access Frame Buffer. VRAM is in
// guest byte order, and the attached display is the standard 13-inch RGB.
type dafb struct {
	vram             []byte
	regs             [0x300 / 4]uint16
	clock            [16]byte
	palette          [256][3]byte
	index, component byte
	pixelClock       uint32
	frameTick        uint32
	cursorTick       uint32
	blankTick        uint32
	framePeriod      uint32
}

func (d *dafb) reset() {
	*d = dafb{vram: d.vram, pixelClock: 31334400}
	d.regs[8/4] = 256
	d.regs[swatchMode/4] = 1
}

func (d *dafb) read(offset uint64, dst []byte, drq bool) {
	for len(dst) > 0 {
		reg, lane := offset&^3, int(offset&3)
		count := min(len(dst), 4-lane)
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], uint32(d.readRegister(reg, drq, lane+count == 4)))
		copy(dst[:count], data[lane:])
		dst, offset = dst[count:], offset+uint64(count)
	}
}

func (d *dafb) readRegister(reg uint64, drq, lowLane bool) uint16 {
	switch reg {
	case dafbSense:
		return 1 // Active-low sense code 6.
	case dafbSCSI:
		value := d.regs[reg/4] &^ 0x200
		if drq {
			value |= 0x200
		}
		return value
	case dafbVersion:
		return d.regs[reg/4]&0x1ff | 0x200
	case swatchCursorAck:
		d.regs[swatchIRQ/4] &^= 4
	case swatchVBLAck:
		d.regs[swatchIRQ/4] &^= 1
	case dafbPalette:
		if lowLane {
			d.component = 0
		}
		return uint16(d.index)
	case dafbColor:
		value := d.palette[d.index][d.component]
		if lowLane {
			d.advanceColor()
		}
		return uint16(value)
	default:
		if reg < 0x300 {
			return d.regs[reg/4]
		}
	}
	return 0
}

func (d *dafb) advanceColor() {
	d.component++
	if d.component == 3 {
		d.component = 0
		d.index++
	}
}

func (d *dafb) write(offset uint64, src []byte) {
	for len(src) > 0 {
		reg, lane := offset&^3, int(offset&3)
		count := min(len(src), 4-lane)
		switch {
		case reg >= 0x300:
			if lane+count == 4 && reg&15 == 0 {
				d.writeClock(int((reg-0x300)>>4), src[count-1])
			}
		case lane+count > 2:
			var data [4]byte
			binary.BigEndian.PutUint32(data[:], uint32(d.regs[reg/4]))
			copy(data[lane:], src[:count])
			d.writeRegister(reg, binary.BigEndian.Uint16(data[2:]))
		}
		src, offset = src[count:], offset+uint64(count)
	}
}

func (d *dafb) writeRegister(reg uint64, value uint16) {
	switch reg {
	case swatchIRQ:
		return // Read-only.
	case swatchIRQEnable:
		d.regs[swatchIRQ/4] &= value
	case swatchCursorAck:
		d.regs[swatchIRQ/4] &^= 4
		return
	case swatchVBLAck:
		d.regs[swatchIRQ/4] &^= 1
		return
	case dafbPalette:
		d.index, d.component = byte(value), 0
	case dafbColor:
		d.palette[d.index][d.component] = byte(value)
		d.advanceColor()
	}
	d.regs[reg/4] = value & 0x0fff
	switch reg {
	case 0x10, swatchCursor, swatchHActive, swatchHFront, swatchHTotal, swatchVActive, swatchVFront, swatchVTotal, dafbPixelBus:
		d.timing()
	}
}

func (d *dafb) writeClock(register int, value byte) {
	d.clock[register] = value & 15
	if register != 15 {
		return
	}
	// DP8531 PLL counter and output divider.
	r := int(d.clock[6])<<8 | int(d.clock[5])<<4 | int(d.clock[4])
	if r == 0 {
		return
	}
	n := int(d.clock[3])<<12 | int(d.clock[2])<<8 | int(d.clock[1])<<4 | int(d.clock[0])
	a, b := (n&31)^31, n>>5
	a, b = min(a, b), max(b, 2)
	d.pixelClock = uint32((20_000_000 * (32*(b-a) + 31*(1+a)) / r) >> d.clock[9])
	d.timing()
}

func (d *dafb) clockDivider() int {
	return 1 << ((d.regs[dafbPixelBus/4] >> 5) & 3)
}

func (d *dafb) timing() {
	horizontal := int(d.regs[swatchHTotal/4]) + 2
	vertical := int(d.regs[swatchVTotal/4]) / 2
	if d.regs[0x10/4]&4 != 0 {
		vertical *= 2
	}
	if d.regs[0x10/4]&8 == 0 {
		horizontal *= d.clockDivider()
	}
	if vertical == 0 || d.pixelClock == 0 {
		d.framePeriod = 0
		return
	}
	line := uint64(horizontal) * 3_133_440
	ticks := func(y int) uint32 { return uint32(line * uint64(y) / uint64(d.pixelClock)) }
	d.framePeriod = max(ticks(vertical), 1)
	d.cursorTick = ticks(int(d.regs[swatchCursor/4]) % vertical)
	d.blankTick = ticks(int(d.regs[swatchVFront/4]) / 2 % vertical)
	if d.frameTick >= d.framePeriod {
		d.frameTick = 0
	}
}

func (d *dafb) tick() {
	if d.framePeriod == 0 {
		return
	}
	if d.frameTick == d.blankTick {
		d.regs[swatchIRQ/4] |= d.regs[swatchIRQEnable/4] & 1
	}
	if d.frameTick == d.cursorTick {
		d.regs[swatchIRQ/4] |= d.regs[swatchIRQEnable/4] & 4
	}
	d.frameTick++
	if d.frameTick == d.framePeriod {
		d.frameTick = 0
	}
}

func (d *dafb) interrupt() bool { return d.regs[swatchIRQ/4] != 0 }

func (d *dafb) framebuffer() (*image.RGBA, error) {
	width := int(d.regs[swatchHFront/4]) - int(d.regs[swatchHActive/4])
	height := int(d.regs[swatchVFront/4]/2) - int(d.regs[swatchVActive/4]/2)
	stride := int(d.regs[8/4]) * 4
	if d.regs[0x10/4]&8 != 0 {
		width /= d.clockDivider()
		stride = 1024
	} else {
		width *= d.clockDivider()
	}
	if d.regs[0x10/4]&4 != 0 {
		height *= 2
	}
	start := int(d.regs[0]&0xfff)<<9 | int(d.regs[1]&15)<<5
	depth := 1 << ((d.regs[dafbPixelBus/4] >> 3) & 3)
	if d.regs[dafbPixelBus/4]&0x1c == 0x1c {
		depth = 32
	}
	rowBytes := (width*depth + 7) / 8
	if width <= 0 || height <= 0 || stride < rowBytes || start+(height-1)*stride+rowBytes > len(d.vram) {
		return nil, fmt.Errorf("quadra700: DAFB timing is not configured")
	}
	frame := image.NewRGBA(image.Rect(0, 0, width, height))
	if d.regs[swatchMode/4]&1 != 0 {
		for i := 3; i < len(frame.Pix); i += 4 {
			frame.Pix[i] = 255
		}
		return frame, nil
	}
	for y := range height {
		row := d.vram[start+y*stride:]
		for x := range width {
			var color [3]byte
			if depth == 32 {
				copy(color[:], row[x*4+1:x*4+4])
			} else {
				index := (row[x*depth/8] >> (8 - depth - x*depth%8)) & byte((1<<depth)-1)
				color = d.palette[index]
			}
			pixel := y*frame.Stride + x*4
			frame.Pix[pixel], frame.Pix[pixel+1], frame.Pix[pixel+2], frame.Pix[pixel+3] = color[0], color[1], color[2], 255
		}
	}
	return frame, nil
}
