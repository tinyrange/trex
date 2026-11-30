// Package rawvideo streams one complete uncompressed RGB24 image per fixed-rate frame.
package rawvideo

import (
	"context"
	"fmt"
	channelpkg "github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/vmm"
	"image"
	"io"
	"time"
)

// Stream keeps capture on the wall clock. A missed deadline holds the previous
// image for its slot. The consumer can distinguish those frames via emitted.
// After the first capture, nil image and nil error re-emits the unchanged raster.
func Stream(ctx, life context.Context, w io.Writer, options vmm.RecordingOptions, start time.Time, capture func(context.Context) (image.Image, error), emitted func(int64, bool)) error {
	period := time.Second / time.Duration(options.FPS)
	maxFrames := int64(options.Duration / period)
	if maxFrames < 1 {
		maxFrames = 1
	}
	var previous, spare []byte
	var count int64
	emit := func(frame []byte, duplicate bool) error {
		if err := channelpkg.WriteAll(w, frame); err != nil {
			return err
		}
		count++
		emitted(count, duplicate)
		return nil
	}
	for count < maxFrames {
		delay := time.Until(start.Add(time.Duration(count) * period))
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		shotCtx, cancel := context.WithTimeout(life, 3*time.Second)
		img, err := capture(shotCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("recording capture: %w", err)
		}
		frame := previous
		if img != nil {
			frame, err = RGB(img, options.Width, options.Height, spare)
			if err != nil {
				return err
			}
		} else if previous == nil {
			return fmt.Errorf("first capture must supply an image")
		}
		// Do not accelerate guest time when capture or encoding misses deadlines.
		// Fill missed slots with the last observed frame and report those duplicates.
		target := int64(time.Since(start) / period)
		if target-count > int64(options.FPS)*5 {
			return fmt.Errorf("recording fell more than five seconds behind real time")
		}
		hold := previous
		if hold == nil {
			hold = frame
		}
		for count < target && count < maxFrames {
			if err := emit(hold, true); err != nil {
				return err
			}
		}
		if count < maxFrames {
			if err := emit(frame, false); err != nil {
				return err
			}
		}
		if img != nil {
			spare, previous = previous, frame
		}
	}
	return nil
}

// Fit the guest raster into a fixed black canvas. Only integer upscales are
// allowed: fractional enlargement gives pixel text uneven stroke widths. A
// source larger than the canvas still uses nearest-neighbor downscaling.
// Lossless refers to encoding this canvas, not to reversing downscaling.
func RGB(src image.Image, width, height int, reuse []byte) ([]byte, error) {
	b := src.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw < 1 || sh < 1 || sw > 16384 || sh > 16384 {
		return nil, fmt.Errorf("invalid source raster")
	}
	dw, dh := width, height
	if int64(sw)*int64(height) > int64(sh)*int64(width) {
		dh = sh * width / sw
	} else {
		dw = sw * height / sh
	}
	if sw <= width && sh <= height {
		scale := min(width/sw, height/sh)
		dw, dh = sw*scale, sh*scale
	}
	if dw < 1 {
		dw = 1
	}
	if dh < 1 {
		dh = 1
	}
	needed := width * height * 3
	var out []byte
	if cap(reuse) < needed {
		out = make([]byte, needed)
	} else {
		out = reuse[:needed]
	}
	if rgba, ok := src.(*image.RGBA); ok && sw == width && sh == height {
		for y := 0; y < height; y++ {
			row := rgba.Pix[y*rgba.Stride:][:width*4]
			dest := out[y*width*3:][:width*3]
			for i, j := 0, 0; i < len(row); i, j = i+4, j+3 {
				dest[j], dest[j+1], dest[j+2] = row[i], row[i+1], row[i+2]
			}
		}
		return out, nil
	}
	if dw != width || dh != height {
		clear(out)
	}
	ox, oy := (width-dw)/2, (height-dh)/2
	if rgba, ok := src.(*image.RGBA); ok {
		for y := 0; y < dh; y++ {
			row := (y * sh / dh) * rgba.Stride
			for x := 0; x < dw; x++ {
				si := row + (x*sw/dw)*4
				di := ((oy+y)*width + ox + x) * 3
				copy(out[di:di+3], rgba.Pix[si:si+3])
			}
		}
		return out, nil
	}
	for y := 0; y < dh; y++ {
		for x := 0; x < dw; x++ {
			red, green, blue, _ := src.At(b.Min.X+x*sw/dw, b.Min.Y+y*sh/dh).RGBA()
			i := ((oy+y)*width + ox + x) * 3
			out[i] = byte(red >> 8)
			out[i+1] = byte(green >> 8)
			out[i+2] = byte(blue >> 8)
		}
	}
	return out, nil
}
