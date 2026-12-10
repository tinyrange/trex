// Package ramfb defines the TinyRangeX shared-memory display ABI.
package ramfb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
)

const (
	Address = 0xe0000000
	Size    = 8 << 20
	Pixels  = 4096
	Magic   = 0x31465254 // "TRF1", ABI version 1

	FormatBGRX   = 1
	FormatMono   = 2
	FormatRGB565 = 3
)

// Header words: magic, active, width, height, stride, pixel format.
// Format 1 is BGRX, format 2 is monochrome (most-significant bit first
// with zero black), and format 3 is little-endian RGB565.
// Each row starts at its declared stride.
// The host supplies magic; the driver publishes active last. Pixels are normal
// guest RAM. Capture must run while the guest CPU is stopped.
func Capture(memory []byte) (*image.RGBA, error) {
	return CaptureInto(memory, nil)
}

// CaptureInto reuses an exclusively owned destination when it has room.
// Like Capture, it requires the guest to remain stopped while reading pixels.
func CaptureInto(memory []byte, dst *image.RGBA) (*image.RGBA, error) {
	layout, err := readLayout(memory)
	if err != nil || layout.width == 0 {
		return nil, err
	}
	w, h, stride, format := layout.width, layout.height, layout.stride, layout.format
	rect := image.Rect(0, 0, int(w), int(h))
	out := dst
	if out == nil || cap(out.Pix) < int(w*h*4) {
		out = image.NewRGBA(rect)
	} else {
		out.Rect = rect
		out.Stride = rect.Dx() * 4
		out.Pix = out.Pix[:int(w*h*4)]
	}
	for y := uint64(0); y < h; y++ {
		src := memory[Pixels+y*stride:]
		dst := out.Pix[int(y)*out.Stride:]
		switch format {
		case FormatMono:
			for x := uint64(0); x < w; x++ {
				var value byte
				if src[x/8]&(0x80>>(x%8)) != 0 {
					value = 255
				}
				dst[x*4], dst[x*4+1], dst[x*4+2], dst[x*4+3] = value, value, value, 255
			}
		case FormatRGB565:
			for x := uint64(0); x < w; x++ {
				pixel := binary.LittleEndian.Uint16(src[x*2:])
				r, g, b := byte(pixel>>11), byte(pixel>>5&63), byte(pixel&31)
				dst[x*4], dst[x*4+1], dst[x*4+2], dst[x*4+3] = r<<3|r>>2, g<<2|g>>4, b<<3|b>>2, 255
			}
		case FormatBGRX:
			for x := uint64(0); x < w*4; x += 4 {
				dst[x], dst[x+1], dst[x+2], dst[x+3] = src[x+2], src[x+1], src[x], 255
			}
		}
	}
	compositeCursor(out, memory)
	return out, nil
}

type layout struct {
	width, height, stride uint64
	format                uint32
}

func readLayout(memory []byte) (layout, error) {
	if len(memory) < Pixels || binary.LittleEndian.Uint32(memory) != Magic || binary.LittleEndian.Uint32(memory[4:]) == 0 {
		return layout{}, nil
	}
	l := layout{
		width:  uint64(binary.LittleEndian.Uint32(memory[8:])),
		height: uint64(binary.LittleEndian.Uint32(memory[12:])),
		stride: uint64(binary.LittleEndian.Uint32(memory[16:])),
		format: binary.LittleEndian.Uint32(memory[20:]),
	}
	if !validPixelLayout(l.width, l.height, l.stride, l.format, len(memory)-Pixels) {
		return layout{}, fmt.Errorf("invalid shared framebuffer layout")
	}
	return l, nil
}

// Snapshot copies the active raster and cursor while the CPU is stopped.
// Reusing the last snapshot permits a cheap comparison on static desktops.
// A nil result means that another display device owns scanout.
func Snapshot(memory, previous []byte) ([]byte, bool, error) {
	l, err := readLayout(memory)
	if err != nil || l.width == 0 {
		return nil, false, err
	}
	active := memory[:Pixels+l.height*l.stride]
	if bytes.Equal(active, previous) {
		return previous, false, nil
	}
	return append(previous[:0], active...), true, nil
}

func validPixelLayout(w, h, stride uint64, format uint32, available int) bool {
	var minimum uint64
	switch format {
	case FormatBGRX:
		minimum = w * 4
	case FormatMono:
		minimum = (w + 7) / 8
	case FormatRGB565:
		minimum = w * 2
	default:
		return false
	}
	return w != 0 && h != 0 && w <= MaxWidth && h <= MaxHeight && stride >= minimum && stride*h <= uint64(available)
}
