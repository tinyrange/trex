package goldfish

import (
	"fmt"
	"image/color"
	"slices"
	"testing"
	"time"

	"github.com/tinyrange/trex/vmm/ramfb"
)

func TestFramebufferPageFlipAndVSync(t *testing.T) {
	var edges []bool
	f := Framebuffer{IRQ: func(level bool) error {
		edges = append(edges, level)
		return nil
	}}
	now := time.Unix(0, 0)
	write := func(reg, value uint64) {
		t.Helper()
		if err := f.Write(reg, 4, value, now); err != nil {
			t.Fatal(err)
		}
	}
	readStatus := func(want uint64) {
		t.Helper()
		if got, err := f.Read(0x08, 4); got != want || err != nil {
			t.Fatalf("status = %#x, %v, want %#x", got, err, want)
		}
	}
	write(0x10, 0x1000)
	readStatus(0)
	write(0x0c, baseUpdate|vsync)
	write(0x10, 0x1000)
	readStatus(baseUpdate)
	readStatus(0)
	if got := f.Deadline(); got != now.Add(refreshPeriod) {
		t.Fatalf("vsync deadline %s", got)
	}
	if err := f.Poll(f.Deadline()); err != nil {
		t.Fatal(err)
	}
	readStatus(vsync)
	write(0x0c, 0)
	if !f.Deadline().IsZero() || !slices.Equal(edges, []bool{true, false, true, false}) {
		t.Fatalf("unexpected interrupt state, edges = %v, deadline = %s", edges, f.Deadline())
	}
}

func TestFramebufferScanoutFollowsDMAAndBlanking(t *testing.T) {
	f := Framebuffer{
		Width: 2, Height: 1,
		Pixels: func(address, size uint64) ([]byte, error) {
			if address != 0x1000 || size != 4 {
				return nil, fmt.Errorf("invalid DMA range %#x, %d", address, size)
			}
			return []byte{0x00, 0xf8, 0xe0, 0x07}, nil
		},
	}
	buffer := make([]byte, ramfb.Pixels+4)
	if f.Scanout(buffer) {
		t.Fatal("scanout before the guest allocated a buffer")
	}
	now := time.Unix(0, 0)
	if err := f.Write(0x10, 4, 0x1000, now); err != nil {
		t.Fatal(err)
	}
	if err := f.Write(0x14, 4, 1, now); err != nil {
		t.Fatal(err)
	}
	if !f.Scanout(buffer) {
		t.Fatal("scanout rejected valid DMA buffer")
	}
	frame, err := ramfb.Capture(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Bounds().Dx() != 1 || frame.Bounds().Dy() != 2 ||
		frame.RGBAAt(0, 0) != (color.RGBA{R: 255, A: 255}) || frame.RGBAAt(0, 1) != (color.RGBA{G: 255, A: 255}) {
		t.Fatalf("wrong rotated scanout: %v %v %v", frame.Bounds(), frame.RGBAAt(0, 0), frame.RGBAAt(0, 1))
	}
	if err := f.Write(0x18, 4, 1, now); err != nil {
		t.Fatal(err)
	}
	if !f.Scanout(buffer) || !slices.Equal(buffer[ramfb.Pixels:], []byte{0, 0, 0, 0}) {
		t.Fatal("blanking left pixels visible")
	}
}
