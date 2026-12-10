// Package goldfish implements devices used by the Android Goldfish and Ranchu boards.
package goldfish

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/tinyrange/trex/vmm/ramfb"
)

const (
	FramebufferSize = 0x100
	vsync           = 1
	baseUpdate      = 2
	refreshPeriod   = time.Second / 60
)

// Framebuffer models the RGB565 scanout with a guest-owned physical DMA buffer.
// Only the platform owner may access it. The memory callback is used with the
// guest paused, so the pixels can be borrowed until the next device operation.
type Framebuffer struct {
	Width, Height uint32
	IRQ           func(bool) error
	Pixels        func(address, size uint64) ([]byte, error)

	base     uint32
	enabled  uint32
	status   uint32
	rotation uint32
	blank    bool
	irq      bool
	next     time.Time
}

func (f *Framebuffer) Read(offset uint64, width int) (uint64, error) {
	if width != 4 || offset&3 != 0 || offset >= FramebufferSize {
		return 0, fmt.Errorf("goldfish framebuffer: invalid register read at %#x (%d bytes)", offset, width)
	}
	switch offset {
	case 0x00:
		return uint64(f.Width), nil
	case 0x04:
		return uint64(f.Height), nil
	case 0x08:
		status := f.status & f.enabled
		f.status = 0
		return uint64(status), f.updateIRQ()
	case 0x0c:
		return uint64(f.enabled), nil
	case 0x1c:
		return uint64(f.Width * 254 / 1600), nil // 160 dpi, in millimeters
	case 0x20:
		return uint64(f.Height * 254 / 1600), nil
	case 0x24:
		return 4, nil // HAL_PIXEL_FORMAT_RGB_565
	default:
		return 0, nil
	}
}

func (f *Framebuffer) Write(offset uint64, width int, value uint64, now time.Time) error {
	if width != 4 || offset&3 != 0 || offset >= FramebufferSize {
		return fmt.Errorf("goldfish framebuffer: invalid register write at %#x (%d bytes)", offset, width)
	}
	switch offset {
	case 0x0c:
		f.enabled = uint32(value) & (vsync | baseUpdate)
		f.status &= f.enabled
		if f.enabled&vsync == 0 {
			f.next = time.Time{}
		} else if f.next.IsZero() {
			f.next = now.Add(refreshPeriod)
		}
	case 0x10:
		f.base = uint32(value)
		f.status |= f.enabled & baseUpdate
	case 0x14:
		f.rotation = uint32(value) & 3
	case 0x18:
		f.blank = value != 0
	}
	return f.updateIRQ()
}

func (f *Framebuffer) Deadline() time.Time { return f.next }

func (f *Framebuffer) Poll(now time.Time) error {
	if f.next.IsZero() || now.Before(f.next) {
		return nil
	}
	f.next = now.Add(refreshPeriod)
	f.status |= vsync
	return f.updateIRQ()
}

func (f *Framebuffer) updateIRQ() error {
	level := f.status&f.enabled != 0
	if level == f.irq {
		return nil
	}
	if f.IRQ != nil {
		if err := f.IRQ(level); err != nil {
			return err
		}
	}
	f.irq = level
	return nil
}

// Scanout writes the current frame into a TRF1 buffer. Inactive scanout leaves
// the supplied buffer unchanged and the caller can retain a firmware display.
func (f *Framebuffer) Scanout(memory []byte) bool {
	width, height := f.Width, f.Height
	if f.base == 0 || width == 0 || height == 0 || width > ramfb.MaxWidth || height > ramfb.MaxHeight {
		return false
	}
	size := uint64(width) * uint64(height) * 2
	if uint64(len(memory)) < ramfb.Pixels+size {
		return false
	}
	pixels := memory[ramfb.Pixels : ramfb.Pixels+size]
	if f.blank {
		clear(pixels)
	} else {
		if f.Pixels == nil {
			return false
		}
		source, err := f.Pixels(uint64(f.base), size)
		if err != nil || uint64(len(source)) != size {
			return false
		}
		switch f.rotation {
		case 0:
			copy(pixels, source)
		case 1, 3:
			for y := uint32(0); y < height; y++ {
				for x := uint32(0); x < width; x++ {
					dst := x*height + (height - y - 1)
					if f.rotation == 3 {
						dst = (width-x-1)*height + y
					}
					i := (y*width + x) * 2
					copy(pixels[dst*2:dst*2+2], source[i:i+2])
				}
			}
		case 2:
			for i := 0; i < len(pixels); i += 2 {
				start := len(pixels) - i - 2
				copy(pixels[start:start+2], source[i:i+2])
			}
		}
	}
	if f.rotation&1 != 0 {
		width, height = height, width
	}
	for i, word := range []uint32{ramfb.Magic, 1, width, height, width * 2, ramfb.FormatRGB565} {
		binary.LittleEndian.PutUint32(memory[i*4:], word)
	}
	return true
}
