package power

import (
	"encoding/binary"
	"fmt"
	"image"
	"slices"
)

const (
	mach64PCIIOBase      = 0xfe000000
	mach64ChipID         = 0x3a004756
	mach64HTotal         = 0x000
	mach64VTotal         = 0x008
	mach64CRTCGen        = 0x01c
	mach64CRTCInterrupt  = 0x018
	mach64CursorColor0   = 0x060
	mach64CursorColor1   = 0x064
	mach64CursorOffset   = 0x068
	mach64CursorPos      = 0x06c
	mach64CursorClip     = 0x070
	mach64GPIO           = 0x078
	mach64Clock          = 0x090
	mach64MemoryControl  = 0x0b0
	mach64DAC            = 0x0c0
	mach64GenTest        = 0x0d0
	mach64CursorEnable   = 1 << 7
	mach64DstOffPitch    = 0x100
	mach64DstYX          = 0x10c
	mach64DstHeightWidth = 0x118
	mach64DstControl     = 0x130
	mach64SrcOffPitch    = 0x180
	mach64SrcYX          = 0x18c
	mach64ScLeftRight    = 0x2a8
	mach64ScTopBottom    = 0x2b4
	mach64WriteMask      = 0x2c8
	mach64PixelWidth     = 0x2d0
	mach64Mix            = 0x2d4
	mach64Source         = 0x2d8
)

const (
	mach64VBlank       byte = 1 << 0
	mach64VBlankEnable byte = 1 << 1
	mach64VBlankStatus byte = 1 << 2
	mach64RasterActive      = 1 << 25
	mach64ReferenceHz       = 14318180
)

type mach64ScanTiming struct{ period, active uint64 } // Microseconds.

// mach64 models the iMac's onboard Rage IIc PCI function and native scanout.
type mach64 struct {
	pci       [256]byte
	memory    []byte
	registers [2048]byte
	pll       [16]byte
	palette   [256][3]byte
	ddc       displayDDC
	dacRead   uint16
	dacWrite  uint16
	dacMask   byte
	scan      mach64ScanTiming
	scanStart uint64
	lastBlank uint64
}

func newMach64() *mach64 {
	// The iMac has 2 MiB onboard and supports a 4 MiB SGRAM SO-DIMM.
	// Use the expanded configuration reported by the display driver to
	// support its 1024x768 32-bit mode.
	g := &mach64{memory: make([]byte, 6<<20), dacMask: 0xff}
	g.registers[mach64MemoryControl] = 9 // MEM_SIZE for 6 MiB on Rage IIc.
	binary.LittleEndian.PutUint32(g.pci[:], 0x47561002)
	binary.LittleEndian.PutUint32(g.pci[8:], 0x0300003a)
	binary.LittleEndian.PutUint32(g.pci[0x2c:], 0x69871002)
	g.pci[0x10], g.pci[0x14], g.pci[0x3c], g.pci[0x3d] = 8, 1, imacVideoIRQ, 1
	binary.LittleEndian.PutUint32(g.registers[0x0e0:], mach64ChipID)
	g.ddc.clock, g.ddc.hostData = true, true
	return g
}

func (g *mach64) clone() *mach64 {
	if g == nil {
		return nil
	}
	result := *g
	result.memory = slices.Clone(g.memory)
	return &result
}

func (g *mach64) config(offset, size int, write bool, value uint64) uint64 {
	if write {
		for i := range size {
			at := offset + i
			written := byte(value >> uint(8*(size-1-i)))
			switch at {
			case 4:
				g.pci[at] = written & 7
			case 0x0c, 0x0d, 0x13, 0x15, 0x16, 0x17, 0x1a, 0x1b, 0x3c, 0x40:
				g.pci[at] = written
			case 0x19:
				g.pci[at] = written & 0xf0
			}
		}
	}
	return loadBE(g.pci[offset:], size)
}

// aperture returns the PCI BAR and its relative position. The third BAR also
// exposes the two register blocks, in reverse order from the linear aperture.
func (g *mach64) aperture(address uint64) (int, int, bool) {
	if g == nil {
		return 0, 0, false
	}
	command := g.pci[4]
	if command&2 != 0 {
		base := uint64(binary.LittleEndian.Uint32(g.pci[0x18:]))
		if base != 0 && address >= base && address-base < 0x1000 {
			return 2, int(address - base), true
		}
		base = uint64(g.pci[0x13]) << 24
		if base != 0 && address >= base && address-base < 0x1000000 {
			return 0, int(address - base), true
		}
	}
	if command&1 != 0 {
		base := mach64PCIIOBase + uint64(binary.LittleEndian.Uint32(g.pci[0x14:])&^3)
		if address >= base && address-base < 0x100 {
			return 1, int(address - base), true
		}
	}
	return 0, 0, false
}

func (g *mach64) access(bar, offset, size int, write bool, value uint64) (uint64, bool) {
	var result uint64
	for i := range size {
		at := offset + i
		b := byte(value >> uint(8*(size-1-i)))
		switch {
		case bar == 2:
			b = g.register((at&0x7ff)^0x400, write, b)
		case bar == 1:
			b = g.register(at, write, b)
		case at >= 0x7ff800 && at < 0x800000:
			b = g.register((at-0x7ff800)^0x400, write, b)
		case at < 0x600000 || at >= 0x800000 && at < 0xe00000:
			address := at & 0x7fffff
			if write {
				g.memory[address] = b
			}
			b = g.memory[address]
		default:
			b = 0xff
		}
		result = result<<8 | uint64(b)
	}
	return result, true
}

func (g *mach64) register(at int, write bool, value byte) byte {
	switch at {
	case mach64CRTCInterrupt:
		if write {
			const status = mach64VBlank | mach64VBlankStatus
			old := g.registers[at]
			g.registers[at] = value&^status | old&mach64VBlank | old&mach64VBlankStatus&^value
		}
		return g.registers[at]
	case mach64DAC, mach64DAC + 1, mach64DAC + 2, mach64DAC + 3:
		return g.dac(at-mach64DAC, write, value)
	case mach64Clock + 2:
		index := (g.registers[mach64Clock+1] >> 2) & 15
		if write && g.registers[mach64Clock+1]&2 != 0 {
			g.pll[index] = value
		}
		return g.pll[index]
	case mach64GPIO + 1, mach64GPIO + 3:
		if write {
			g.registers[at] = value
			lines := g.registers[mach64GPIO+1] | ^g.registers[mach64GPIO+3]
			g.ddc.pins(lines&0x20 != 0, lines&0x10 != 0)
		}
		if at == mach64GPIO+3 {
			return g.registers[at]
		}
		// SDA and SCL are pulled up when pins are configured as inputs.
		direction := g.registers[mach64GPIO+3]
		pullups := byte(0x30)
		if g.ddc.dataLow {
			pullups &^= 0x10
		}
		return g.registers[at]&direction | pullups&^direction
	}
	if write && (at < 0xe0 || at >= 0xe4) {
		g.registers[at] = value
		if at == mach64DstHeightWidth+3 {
			g.copyRectangle()
		}
	}
	return g.registers[at]
}

// copyRectangle handles the Mach64 screen-to-screen BitBlt used by
// CoreGraphics to present a window from an offscreen surface. Both surfaces
// live in SGRAM and can have different pitches or overlap.
func (g *mach64) copyRectangle() {
	reg := func(at int) uint32 { return binary.LittleEndian.Uint32(g.registers[at:]) }
	if reg(mach64GenTest)&0x100 == 0 || reg(mach64Source) != 0x300 ||
		reg(mach64Mix)>>16&31 != 7 || reg(mach64WriteMask) != 0xffffffff ||
		reg(0x308) != 0 { // Color comparison disabled.
		return
	}
	format := reg(mach64PixelWidth)
	if format&15 != format>>8&15 {
		return
	}
	var pixelBytes int
	switch format & 15 {
	case 2:
		pixelBytes = 1
	case 3, 4:
		pixelBytes = 2
	case 5:
		pixelBytes = 3
	case 6:
		pixelBytes = 4
	default:
		return
	}
	signedX := func(v uint32) int { return int(int32(v<<19) >> 19) }
	signedY := func(v uint32) int { return int(int32(v<<17) >> 17) }
	point := func(at int) image.Point {
		v := reg(at)
		return image.Pt(signedX(v>>16), signedY(v))
	}
	size := reg(mach64DstHeightWidth)
	w, h := int(size>>16&0x1fff), int(size&0x7fff)
	dst, src := point(mach64DstYX), point(mach64SrcYX)
	direction := reg(mach64DstControl)
	if direction&1 == 0 {
		dst.X -= w - 1
		src.X -= w - 1
	}
	if direction&2 == 0 {
		dst.Y -= h - 1
		src.Y -= h - 1
	}
	delta := src.Sub(dst)
	hClip, vClip := reg(mach64ScLeftRight), reg(mach64ScTopBottom)
	clip := image.Rectangle{
		Min: image.Pt(signedX(hClip), signedY(vClip)),
		Max: image.Pt(signedX(hClip>>16)+1, signedY(vClip>>16)+1),
	}
	area := (image.Rectangle{Min: dst, Max: dst.Add(image.Pt(w, h))}).Intersect(clip)
	if area.Empty() {
		return
	}
	surface := func(at int) (int, int) {
		v := reg(at)
		return int(v&0xfffff) * 8, int(v>>22) * 8
	}
	srcBase, srcPitch := surface(mach64SrcOffPitch)
	dstBase, dstPitch := surface(mach64DstOffPitch)
	for row := range area.Dy() {
		y := area.Min.Y + row
		if direction&2 == 0 {
			y = area.Max.Y - 1 - row
		}
		// Use wide arithmetic even on 32-bit hosts. Clip both ends of a
		// scanline to the physical memory that backs the two surfaces.
		s := int64(srcBase) + int64((y+delta.Y)*srcPitch+area.Min.X+delta.X)*int64(pixelBytes)
		d := int64(dstBase) + int64(y*dstPitch+area.Min.X)*int64(pixelBytes)
		start := max(0, -s, -d)
		end := min(int64(area.Dx()*pixelBytes), int64(len(g.memory))-s, int64(len(g.memory))-d)
		if start >= end {
			continue
		}
		out, in := g.memory[d+start:d+end], g.memory[s+start:s+end]
		// The engine walks in the programmed X direction, including when
		// an overlapping copy overwrites source pixels still to be read.
		switch {
		case direction&1 != 0 && d > s && d-s < end-start:
			for i := range out {
				out[i] = in[i]
			}
		case direction&1 == 0 && s > d && s-d < end-start:
			for i := len(out) - 1; i >= 0; i-- {
				out[i] = in[i]
			}
		default:
			copy(out, in)
		}
	}
}

func (g *mach64) scanTiming() mach64ScanTiming {
	control := binary.LittleEndian.Uint32(g.registers[mach64CRTCGen:])
	if control&mach64RasterActive == 0 {
		return mach64ScanTiming{}
	}
	h := binary.LittleEndian.Uint32(g.registers[mach64HTotal:])
	v := binary.LittleEndian.Uint32(g.registers[mach64VTotal:])
	xTotal := uint64((h&0x1ff)+1) * 8
	yTotal, yVisible := uint64(v&0x7ff)+1, uint64(v>>16&0x7ff)+1
	clock := g.registers[mach64Clock] & 3
	ref, feedback := uint64(g.pll[2]), uint64(g.pll[7+clock])
	if yTotal <= yVisible || ref == 0 || feedback == 0 {
		return mach64ScanTiming{}
	}
	postSelector := g.pll[6] >> (2 * clock) & 3
	postSelector |= (g.pll[11] >> (4 + clock) & 1) << 2
	post := [...]uint64{1, 2, 4, 8, 3, 5, 6, 12}[postSelector]
	line := xTotal * ref * post * 1000000
	pixel := 2 * mach64ReferenceHz * feedback
	return mach64ScanTiming{period: (line*yTotal + pixel/2) / pixel, active: (line*yVisible + pixel/2) / pixel}
}

func (g *mach64) advance(now uint64) bool {
	timing := g.scanTiming()
	if timing != g.scan {
		g.scan, g.scanStart, g.lastBlank = timing, now, 0
	}
	control := &g.registers[mach64CRTCInterrupt]
	*control &^= mach64VBlank
	if timing.period != 0 {
		elapsed := now - g.scanStart
		if elapsed%timing.period >= timing.active {
			*control |= mach64VBlank
		}
		if elapsed >= timing.active {
			blank := 1 + (elapsed-timing.active)/timing.period
			if blank > g.lastBlank {
				g.lastBlank = blank
				*control |= mach64VBlankStatus
			}
		}
	}
	const mask = mach64VBlankEnable | mach64VBlankStatus
	return *control&mask == mask
}

func (g *mach64) dac(port int, write bool, value byte) byte {
	switch port {
	case 0:
		if write {
			g.dacWrite = uint16(value) * 3
		}
		return byte(g.dacWrite / 3)
	case 1:
		if write {
			g.palette[g.dacWrite/3][g.dacWrite%3] = value
			g.dacWrite = (g.dacWrite + 1) % (256 * 3)
			return value
		}
		result := g.palette[g.dacRead/3][g.dacRead%3]
		g.dacRead = (g.dacRead + 1) % (256 * 3)
		return result
	case 2:
		if write {
			g.dacMask = value
		}
		return g.dacMask
	default:
		if write {
			g.dacRead = uint16(value) * 3
		}
		return byte(g.dacRead / 3)
	}
}

func (g *mach64) screen() (*image.RGBA, error) {
	control := binary.LittleEndian.Uint32(g.registers[mach64CRTCGen:])
	if control&0x03000040 != 0x03000000 {
		return nil, fmt.Errorf("Rage IIc native display is disabled")
	}
	width := (int(binary.LittleEndian.Uint32(g.registers[:])>>16&0xff) + 1) * 8
	height := int(binary.LittleEndian.Uint32(g.registers[8:])>>16&0x7ff) + 1
	address := binary.LittleEndian.Uint32(g.registers[0x14:])
	start := int(address&0xfffff) * 8
	pitch := int(address>>22) * 8
	format := (control >> 8) & 7
	var pixelBytes int
	switch format {
	case 2:
		pixelBytes = 1
	case 3, 4:
		pixelBytes = 2
	case 6:
		pixelBytes = 4
	default:
		return nil, fmt.Errorf("unsupported Rage IIc pixel format %d", format)
	}
	if pitch < width || start+((height-1)*pitch+width)*pixelBytes > len(g.memory) {
		return nil, fmt.Errorf("Rage IIc framebuffer exceeds video memory: %dx%d, %d bytes per pixel, pitch %d, offset %#x, VRAM %d bytes",
			width, height, pixelBytes, pitch, start, len(g.memory))
	}
	frame := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		src := start + y*pitch*pixelBytes
		dst := y * frame.Stride
		for x := range width {
			rgb := g.pixel(format, g.memory[src+x*pixelBytes:])
			copy(frame.Pix[dst+x*4:], rgb[:])
			frame.Pix[dst+x*4+3] = 0xff
		}
	}
	g.drawCursor(frame)
	return frame, nil
}

func (g *mach64) drawCursor(frame *image.RGBA) {
	if g.registers[mach64GenTest]&mach64CursorEnable == 0 {
		return
	}
	const side, stride = 64, 16
	words := binary.LittleEndian
	start := int(words.Uint32(g.registers[mach64CursorOffset:])&0xffffff) * 8
	pos, clip := words.Uint32(g.registers[mach64CursorPos:]), words.Uint32(g.registers[mach64CursorClip:])
	x, y := int(pos&0x7ff), int(pos>>16&0x7ff)
	skipX, skipY := int(clip&63), int(clip>>16&63)
	width := min(side-skipX, frame.Rect.Dx()-x)
	height := min(side-skipY, frame.Rect.Dy()-y)
	if width <= 0 || height <= 0 || start+height*stride > len(g.memory) {
		return
	}
	colors := [2][3]byte{
		{g.registers[mach64CursorColor0+3], g.registers[mach64CursorColor0+2], g.registers[mach64CursorColor0+1]},
		{g.registers[mach64CursorColor1+3], g.registers[mach64CursorColor1+2], g.registers[mach64CursorColor1+1]},
	}
	for row := range height {
		pattern := g.memory[start+row*stride:]
		for col := range width {
			bit := (skipX + col) * 2
			pixel := pattern[bit/8] >> (bit % 8) & 3
			dst := frame.Pix[frame.PixOffset(x+col, y+row):]
			switch pixel {
			case 0, 1:
				copy(dst, colors[pixel][:])
			case 3:
				dst[0], dst[1], dst[2] = ^dst[0], ^dst[1], ^dst[2]
			}
		}
	}
}

func (g *mach64) pixel(format uint32, data []byte) [3]byte {
	five := func(value uint16) byte {
		value &= 31
		return byte(value<<3 | value>>2)
	}
	switch format {
	case 2:
		return g.palette[data[0]&g.dacMask]
	case 3:
		v := binary.BigEndian.Uint16(data)
		return [3]byte{five(v >> 10), five(v >> 5), five(v)}
	case 4:
		v := binary.LittleEndian.Uint16(data)
		green := byte(v>>5) & 63
		return [3]byte{five(v >> 11), green<<2 | green>>4, five(v)}
	default:
		return [3]byte{data[1], data[2], data[3]}
	}
}
