package cc

import (
	"encoding/binary"
	"fmt"
	"image"

	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor"
)

const (
	svgaPort          = 0x4560
	svgaVRAM          = 4 << 20
	svgaFIFOSize      = 64 << 10
	svgaMaxWidth      = 1024
	svgaMaxHeight     = 768
	svgaVersion       = 0x90000002
	svgaRectangleFill = 2
	svgaRectangleCopy = 3
	svgaDefineCursor  = 19
	svgaUpdate        = 1
	svgaPitchLock     = 32
	svgaCapPitchLock  = 1 << 17
)

const (
	svgaID = iota
	svgaEnable
	svgaWidth
	svgaHeight
	svgaMaxX
	svgaMaxY
	svgaDepth
	svgaBitsPerPixel
	svgaPseudocolor
	svgaRedMask
	svgaGreenMask
	svgaBlueMask
	svgaBytesPerLine
	svgaFramebufferStart
	svgaFramebufferOffset
	svgaVRAMSize
	svgaFramebufferSize
	svgaCapabilities
	svgaFIFOStart
	svgaFIFOLength
	svgaConfigured
	svgaSync
	svgaBusy
	svgaGuestID
	svgaCursorID
	svgaCursorX
	svgaCursorY
	svgaCursorOn
	svgaHostBPP
)

type svgaDisplay struct {
	pixels, fifo []byte
	index        uint32
	version      uint32
	guestID      uint32
	x, y         int
	pitchLock    uint32
	enabled      bool
	configured   bool

	cursor           *svgaCursor
	cursorX, cursorY int
	cursorID         uint32
	cursorVisible    bool
}

type svgaCursor struct {
	id               uint32
	width, height    int
	hotX, hotY       int
	andMask, xorMask []uint32
}

func newSVGAPCI() *pciDisplay {
	d := &pciDisplay{}
	binary.LittleEndian.PutUint16(d.config[0:], 0x15ad)
	binary.LittleEndian.PutUint16(d.config[2:], 0x0405)
	d.config[4] = 3
	d.config[11] = 3
	d.config[0x3c] = 0xff
	d.addBAR(0, svgaPort|1, 0xfffffff1)
	d.addBAR(1, ramfb.Address, ^uint32(svgaVRAM-1))
	d.addBAR(2, ramfb.Address+svgaVRAM, ^uint32(svgaFIFOSize-1))
	return d
}

func newSVGA(memory []byte) *svgaDisplay {
	return &svgaDisplay{
		pixels: memory[:svgaVRAM], fifo: memory[svgaVRAM : svgaVRAM+svgaFIFOSize],
		version: svgaVersion, x: 640, y: 480,
	}
}

func (d *svgaDisplay) io(ex hypervisor.X86Exit) error {
	if ex.Size != 4 || len(ex.Data) != 4*int(ex.Count) {
		return fmt.Errorf("SVGA registers require DWORD I/O")
	}
	for at := 0; at < len(ex.Data); at += 4 {
		word := ex.Data[at : at+4]
		switch {
		case ex.Port == svgaPort && ex.Write:
			d.index = binary.LittleEndian.Uint32(word)
		case ex.Port == svgaPort:
			binary.LittleEndian.PutUint32(word, d.index)
		case ex.Write:
			if err := d.write(d.index, binary.LittleEndian.Uint32(word)); err != nil {
				return err
			}
		default:
			binary.LittleEndian.PutUint32(word, d.read(d.index))
		}
	}
	return nil
}

func (d *svgaDisplay) read(index uint32) uint32 {
	switch index {
	case svgaID:
		return d.version
	case svgaEnable:
		if d.enabled {
			return 1
		}
	case svgaWidth:
		return uint32(d.x)
	case svgaHeight:
		return uint32(d.y)
	case svgaMaxX:
		return svgaMaxWidth
	case svgaMaxY:
		return svgaMaxHeight
	case svgaDepth:
		return 24
	case svgaBitsPerPixel, svgaHostBPP:
		return 32
	case svgaRedMask:
		return 0xff0000
	case svgaGreenMask:
		return 0x00ff00
	case svgaBlueMask:
		return 0x0000ff
	case svgaBytesPerLine:
		return uint32(d.stride())
	case svgaFramebufferStart:
		return ramfb.Address
	case svgaVRAMSize, svgaFramebufferSize:
		return svgaVRAM
	case svgaCapabilities:
		return 1<<0 | 1<<1 | 1<<5 | svgaCapPitchLock // rectangle fill, rectangle copy, cursor, pitch lock
	case svgaPitchLock:
		return d.pitchLock
	case svgaFIFOStart:
		return ramfb.Address + svgaVRAM
	case svgaFIFOLength:
		return svgaFIFOSize
	case svgaConfigured:
		if d.configured {
			return 1
		}
	case svgaGuestID:
		return d.guestID
	case svgaCursorID:
		return d.cursorID
	case svgaCursorX:
		return uint32(d.cursorX)
	case svgaCursorY:
		return uint32(d.cursorY)
	case svgaCursorOn:
		if d.cursorVisible {
			return 1
		}
	}
	return 0
}

func (d *svgaDisplay) write(index, value uint32) error {
	switch index {
	case svgaID:
		if value >= svgaVersion-2 && value <= svgaVersion {
			d.version = value
		}
	case svgaEnable:
		d.enabled = value != 0
	case svgaWidth:
		if value > 0 && value <= svgaMaxWidth {
			d.x = int(value)
		}
	case svgaHeight:
		if value > 0 && value <= svgaMaxHeight {
			d.y = int(value)
		}
	case svgaPitchLock:
		if value&3 == 0 && value <= svgaVRAM/svgaMaxHeight {
			d.pitchLock = value
		}
	case svgaConfigured:
		d.configured = value != 0
	case svgaSync:
		if d.configured {
			return d.drainFIFO()
		}
	case svgaGuestID:
		d.guestID = value
	case svgaCursorID:
		d.cursorID = value
	case svgaCursorX:
		d.cursorX = int(int32(value))
	case svgaCursorY:
		d.cursorY = int(int32(value))
	case svgaCursorOn:
		d.cursorVisible = value == 1 || value == 3
	}
	return nil
}

func (d *svgaDisplay) drainFIFO() error {
	le := binary.LittleEndian
	minimum, maximum := int(le.Uint32(d.fifo)), int(le.Uint32(d.fifo[4:]))
	next, stop := int(le.Uint32(d.fifo[8:])), int(le.Uint32(d.fifo[12:]))
	if minimum < 16 || maximum > len(d.fifo) || minimum >= maximum ||
		next < minimum || next >= maximum || stop < minimum || stop >= maximum ||
		(minimum|maximum|next|stop)&3 != 0 {
		return fmt.Errorf("SVGA FIFO has invalid bounds")
	}
	pending := next - stop
	if pending < 0 {
		pending += maximum - minimum
	}
	read := func() uint32 {
		word := le.Uint32(d.fifo[stop:])
		stop += 4
		if stop == maximum {
			stop = minimum
		}
		pending -= 4
		return word
	}
	for pending != 0 {
		command := read()
		var args [7]uint32
		count := 0
		switch command {
		case svgaUpdate:
			count = 4
		case svgaRectangleFill:
			count = 5
		case svgaRectangleCopy:
			count = 6
		case svgaDefineCursor:
			count = 7
		default:
			return fmt.Errorf("unsupported SVGA FIFO command %d", command)
		}
		if pending < 4*count {
			return fmt.Errorf("incomplete SVGA FIFO command %d", command)
		}
		for i := range count {
			args[i] = read()
		}
		switch command {
		case svgaRectangleFill:
			d.fill(args[0], int(args[1]), int(args[2]), int(args[3]), int(args[4]))
		case svgaRectangleCopy:
			d.copy(int(args[0]), int(args[1]), int(args[2]), int(args[3]), int(args[4]), int(args[5]))
		case svgaDefineCursor:
			width, height := int(args[3]), int(args[4])
			if width < 1 || width > 64 || height < 1 || height > 64 || args[5] != 1 || args[6] != 1 {
				return fmt.Errorf("unsupported SVGA cursor format")
			}
			words := (width + 31) / 32 * height
			if pending < words*8 {
				return fmt.Errorf("incomplete SVGA cursor bitmap")
			}
			cursor := &svgaCursor{
				id: args[0], hotX: int(int32(args[1])), hotY: int(int32(args[2])), width: width, height: height,
				andMask: make([]uint32, words), xorMask: make([]uint32, words),
			}
			for i := range words {
				cursor.andMask[i] = read()
			}
			for i := range words {
				cursor.xorMask[i] = read()
			}
			d.cursor = cursor
		}
		le.PutUint32(d.fifo[12:], uint32(stop))
	}
	return nil
}

func (d *svgaDisplay) stride() int { return max(d.x*4, int(d.pitchLock)) }

func (d *svgaDisplay) fill(pixel uint32, x, y, width, height int) {
	width, height = min(width, d.x-x), min(height, d.y-y)
	if width <= 0 || height <= 0 {
		return
	}
	stride := d.stride()
	for dy := range height {
		row := (y+dy)*stride + x*4
		for dx := range width {
			binary.LittleEndian.PutUint32(d.pixels[row+dx*4:], pixel)
		}
	}
}

func (d *svgaDisplay) copy(sx, sy, dx, dy, width, height int) {
	width, height = min(width, d.x-sx, d.x-dx), min(height, d.y-sy, d.y-dy)
	if width <= 0 || height <= 0 {
		return
	}
	stride := d.stride()
	for line := range height {
		y := line
		if dy > sy {
			y = height - line - 1
		}
		from, to := (sy+y)*stride+sx*4, (dy+y)*stride+dx*4
		copy(d.pixels[to:to+width*4], d.pixels[from:from+width*4])
	}
}

func (d *svgaDisplay) capture(out *image.RGBA) *image.RGBA {
	bounds := image.Rect(0, 0, d.x, d.y)
	if out == nil || out.Bounds() != bounds {
		out = image.NewRGBA(bounds)
	}
	stride := d.stride()
	for y := range d.y {
		for x := range d.x {
			i := y*stride + x*4
			j := y*out.Stride + x*4
			out.Pix[j], out.Pix[j+1], out.Pix[j+2], out.Pix[j+3] = d.pixels[i+2], d.pixels[i+1], d.pixels[i], 255
		}
	}
	c := d.cursor
	if c == nil || !d.cursorVisible || c.id != d.cursorID {
		return out
	}
	origin := image.Pt(d.cursorX-c.hotX, d.cursorY-c.hotY)
	r := image.Rectangle{Min: origin, Max: origin.Add(image.Pt(c.width, c.height))}.Intersect(bounds)
	words := (c.width + 31) / 32
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			column := x - origin.X
			word := (y-origin.Y)*words + column/32
			bit := uint32(1) << (column%32/8*8 + (7 - column%8))
			i := y*out.Stride + x*4
			for k := 0; k < 3; k++ {
				if c.andMask[word]&bit == 0 {
					out.Pix[i+k] = 0
				}
				if c.xorMask[word]&bit != 0 {
					out.Pix[i+k] ^= 255
				}
			}
		}
	}
	return out
}
