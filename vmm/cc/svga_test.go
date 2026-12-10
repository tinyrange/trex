package cc

import (
	"encoding/binary"
	"image/color"
	"testing"

	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor"
)

func TestSVGAEnumeratesWithoutACPI(t *testing.T) {
	p := &pc{pciDisplay: newSVGAPCI(), svga: newSVGA(make([]byte, ramfb.Size))}
	le := binary.LittleEndian
	buf := le.AppendUint32(nil, 0x80001000)
	if err := p.handleIO(hypervisor.X86Exit{Port: 0xcf8, Size: 4, Count: 1, Write: true, Data: buf}); err != nil {
		t.Fatal(err)
	}
	if err := p.handleIO(hypervisor.X86Exit{Port: 0xcfc, Size: 4, Count: 1, Data: buf}); err != nil {
		t.Fatal(err)
	}
	if id := le.Uint32(buf); id != 0x040515ad {
		t.Fatalf("SVGA PCI class failed to enumerate: %#x", id)
	}
}

func TestSVGAFIFOWrapAndCapture(t *testing.T) {
	d := newSVGA(make([]byte, ramfb.Size))
	d.x, d.y, d.configured = 6, 3, true
	if err := d.write(svgaPitchLock, 32); err != nil {
		t.Fatal(err)
	}
	if got := d.read(svgaBytesPerLine); got != 32 {
		t.Fatalf("locked pitch = %d, want 32", got)
	}
	le := binary.LittleEndian
	minimum, maximum, stop := 16, 96, 88
	at := stop
	for _, word := range []uint32{
		svgaRectangleFill, 0x112233, 1, 1, 3, 1,
		svgaRectangleCopy, 1, 1, 2, 2, 3, 1,
		svgaUpdate, 0, 0, 6, 3,
	} {
		le.PutUint32(d.fifo[at:], word)
		at += 4
		if at == maximum {
			at = minimum
		}
	}
	for i, offset := range []int{minimum, maximum, at, stop} {
		le.PutUint32(d.fifo[i*4:], uint32(offset))
	}
	if err := d.write(svgaSync, 1); err != nil {
		t.Fatal(err)
	}
	if le.Uint32(d.fifo[12:]) != uint32(at) {
		t.Fatal("FIFO stop did not catch up to the producer")
	}
	frame := d.capture(nil)
	want := color.RGBA{R: 0x11, G: 0x22, B: 0x33, A: 0xff}
	if frame.RGBAAt(4, 2) != want || frame.RGBAAt(5, 2) != (color.RGBA{A: 0xff}) {
		t.Fatal("SVGA rendered the wrong pixels")
	}
	if pixel := binary.LittleEndian.Uint32(d.pixels[2*32+4*4:]); pixel != 0x112233 {
		t.Fatalf("SVGA did not honor locked pitch when copying pixels: %#x", pixel)
	}
	le.PutUint32(d.fifo[8:], uint32(maximum))
	if err := d.write(svgaSync, 1); err == nil {
		t.Fatal("out-of-range FIFO pointer accepted")
	}
}
