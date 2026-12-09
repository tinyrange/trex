package macii

import (
	"encoding/binary"
	"image/color"
	"testing"
)

func TestDAFBScanoutUsesGuestBaseStrideAndPalette(t *testing.T) {
	d := &dafb{vram: make([]byte, dafbRAMSize)}
	d.reset()
	put := func(register uint64, value uint32) {
		var bytes [4]byte
		binary.BigEndian.PutUint32(bytes[:], value)
		d.write(register, bytes[:])
	}
	put(4, 1) // VRAM base 32.
	put(8, 2) // Eight bytes per row.
	put(dafbPixelBus, 0x10)
	put(swatchMode, 0)
	put(swatchHActive, 4)
	put(swatchHFront, 6)
	put(swatchVActive, 2)
	put(swatchVFront, 6)
	put(dafbPalette, 1)
	put(dafbColor, 0x12)
	put(dafbColor, 0x34)
	put(dafbColor, 0x56)
	d.vram[32], d.vram[40] = 0x01, 0x10
	frame, err := d.framebuffer()
	if err != nil {
		t.Fatal(err)
	}
	if frame.Bounds().Dx() != 2 || frame.Bounds().Dy() != 2 {
		t.Fatalf("frame size = %v", frame.Bounds())
	}
	want := color.RGBA{0x12, 0x34, 0x56, 255}
	black := color.RGBA{0, 0, 0, 255}
	if frame.RGBAAt(0, 0) != black || frame.RGBAAt(1, 0) != want || frame.RGBAAt(0, 1) != want || frame.RGBAAt(1, 1) != black {
		t.Fatalf("unexpected frame pixels %x", frame.Pix)
	}
}
