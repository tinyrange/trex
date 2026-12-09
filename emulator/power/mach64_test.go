package power

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"math/bits"
	"testing"
)

// Program the registers through the little-endian memory-mapped aperture,
// just as the guest's Rage driver does.
func blitRegister(video *mach64, at int, value uint32) {
	video.access(0, 0x7ffc00+at, 4, true, uint64(bits.ReverseBytes32(value)))
}

func TestMach64ClippedWindowCopy(t *testing.T) {
	video := newMach64()
	for at, value := range map[int]uint32{
		mach64GenTest: 0x180, mach64PixelWidth: 0x62000606,
		mach64WriteMask: 0xffffffff, mach64Mix: 0x70003, mach64Source: 0x300,
		mach64SrcOffPitch: 1<<22 | 0x20, mach64DstOffPitch: 2<<22 | 0x80,
		mach64SrcYX: 1<<16 | 2, mach64DstYX: 3<<16 | 3, mach64DstControl: 1,
		mach64ScLeftRight: 6<<16 | 4, mach64ScTopBottom: 2<<16 | 1,
	} {
		blitRegister(video, at, value)
	}
	for i := range 24 {
		binary.BigEndian.PutUint32(video.memory[0x100+4*i:], uint32(0xfedc1000+i))
	}
	// The first row is at the bottom in this bottom-to-top command.
	blitRegister(video, mach64DstHeightWidth, 5<<16|3)
	for y := range 4 {
		for x := range 16 {
			got := binary.BigEndian.Uint32(video.memory[0x400+4*(y*16+x):])
			var want uint32
			if x >= 4 && x <= 6 && y >= 1 && y <= 2 {
				want = uint32(0xfedc1000 + (y-1)*8 + x - 2)
			}
			if got != want {
				t.Fatalf("pixel (%d,%d) = %#x, want %#x", x, y, got, want)
			}
		}
	}
}

func TestMach64OverlappingWindowCopy(t *testing.T) {
	video := newMach64()
	for at, value := range map[int]uint32{
		mach64GenTest: 0x100, mach64PixelWidth: 0x202,
		mach64WriteMask: 0xffffffff, mach64Mix: 0x70003, mach64Source: 0x300,
		mach64SrcOffPitch: 1 << 22, mach64DstOffPitch: 1 << 22,
		mach64ScLeftRight: 7 << 16, mach64ScTopBottom: 1 << 16,
	} {
		blitRegister(video, at, value)
	}
	for _, tc := range []struct {
		direction, sx, dx uint32
		want              string
	}{
		{2, 5, 7, "ababcdef"}, // right to left
		{3, 0, 2, "abababab"}, // forward traversal overwrites subsequent source pixels
	} {
		copy(video.memory, "abcdefgh")
		blitRegister(video, mach64DstControl, tc.direction)
		blitRegister(video, mach64SrcYX, tc.sx<<16)
		blitRegister(video, mach64DstYX, tc.dx<<16)
		blitRegister(video, mach64DstHeightWidth, 6<<16|1)
		if !bytes.Equal(video.memory[:8], []byte(tc.want)) {
			t.Fatalf("direction %d: got %q, want %q", tc.direction, video.memory[:8], tc.want)
		}
	}
}

func TestMach64VerticalBlankInterrupt(t *testing.T) {
	video := newMach64()
	beams := binary.LittleEndian
	beams.PutUint32(video.registers[mach64HTotal:], 99)
	beams.PutUint32(video.registers[mach64VTotal:], 524|479<<16)
	beams.PutUint32(video.registers[mach64CRTCGen:], mach64RasterActive)
	video.pll[2], video.pll[6], video.pll[7] = 46, 1, 81
	if period := video.scanTiming().period; period < 16650 || period > 16670 {
		t.Fatalf("800 by 525 raster period = %d microseconds", period)
	}
	video.register(mach64CRTCInterrupt, true, mach64VBlankEnable|mach64VBlank)
	video.advance(100)
	blank, nextFrame := 100+video.scan.active, 100+video.scan.period
	if video.advance(blank-1) || video.register(mach64CRTCInterrupt, false, 0) != mach64VBlankEnable {
		t.Fatal("vblank occurred before all visible lines")
	}
	if !video.advance(blank) || video.register(mach64CRTCInterrupt, false, 0) != mach64VBlankEnable|mach64VBlank|mach64VBlankStatus {
		t.Fatal("vblank did not assert and latch its interrupt")
	}
	if !video.advance(nextFrame) || video.register(mach64CRTCInterrupt, false, 0) != mach64VBlankEnable|mach64VBlankStatus {
		t.Fatal("the pending interrupt did not survive the end of vblank")
	}
	video.register(mach64CRTCInterrupt, true, mach64VBlankEnable|mach64VBlankStatus)
	if video.advance(nextFrame) || !video.advance(nextFrame+video.scan.active) {
		t.Fatal("acknowledging vblank did not release the line until the next retrace")
	}
}

func TestMach64PCIScanout(t *testing.T) {
	m := NewMachine(Config{Memory: 2 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	m.grackle.video = newMach64()
	c := m.CPUs[0]
	config := func(reg, value uint32) {
		t.Helper()
		c.Store(grackleConfigAddr, 4, uint64(bits.ReverseBytes32(0x80009000|reg)))
		c.Store(grackleConfigData, 4, uint64(bits.ReverseBytes32(value)))
	}
	const vram, mmio = 0x81000000, 0x82000400
	config(0x04, 2)
	config(0x10, ^uint32(0))
	if size, ok := c.Load(grackleConfigData, 4); !ok || size != 0x080000ff {
		t.Fatalf("video BAR probe read %#x, %v", size, ok)
	}
	config(0x10, vram)
	config(0x18, mmio&^0xfff)
	if id, ok := c.Load(mmio+0xe0, 4); !ok || uint32(id) != bits.ReverseBytes32(mach64ChipID) {
		t.Fatalf("video register chip ID %#x, %v", id, ok)
	}
	register := func(offset uint64, value uint32) {
		t.Helper()
		if !c.Store(mmio+offset, 4, uint64(bits.ReverseBytes32(value))) {
			t.Fatalf("could not write display register at %#x", offset)
		}
	}
	register(0x14, 1<<22)
	register(mach64CRTCGen, 0x03000600)
	c.Store(vram, 4, 0x00f01e42)
	cp := m.Checkpoint()
	c.Store(vram+0x800000, 4, 0x00555555)
	if err := m.Restore(cp); err != nil {
		t.Fatal(err)
	}
	frame, err := m.grackle.video.screen()
	if err != nil {
		t.Fatal(err)
	}
	if frame.Bounds().Dx() != 8 || frame.Bounds().Dy() != 1 || frame.RGBAAt(0, 0) != (color.RGBA{240, 30, 66, 255}) {
		t.Fatalf("frame bounds %v, pixel %v", frame.Bounds(), frame.RGBAAt(0, 0))
	}
}

func TestMach64CursorCompositesOverScanout(t *testing.T) {
	video := newMach64()
	words := binary.LittleEndian
	words.PutUint32(video.registers[mach64VTotal:], 1<<16)
	words.PutUint32(video.registers[0x14:], 1<<22)
	words.PutUint32(video.registers[mach64CRTCGen:], 0x03000200)
	video.palette[0] = [3]byte{0x12, 0x34, 0x56}
	video.registers[mach64GenTest] = mach64CursorEnable
	words.PutUint32(video.registers[mach64CursorColor0:], 0xf1f2f300)
	words.PutUint32(video.registers[mach64CursorColor1:], 0xa1a2a300)
	words.PutUint32(video.registers[mach64CursorOffset:], 0x20)
	words.PutUint32(video.registers[mach64CursorPos:], 1<<16|4)
	words.PutUint32(video.registers[mach64CursorClip:], 63<<16)
	video.memory[0x100] = 0xe4 // Colors 0 and 1, transparent, inverted.
	frame, err := video.screen()
	if err != nil {
		t.Fatal(err)
	}
	want := []color.RGBA{
		{0x12, 0x34, 0x56, 255},
		{0xf1, 0xf2, 0xf3, 255},
		{0xa1, 0xa2, 0xa3, 255},
		{0x12, 0x34, 0x56, 255},
		{0xed, 0xcb, 0xa9, 255},
	}
	for i, expected := range want {
		if got := frame.RGBAAt(i+3, 1); got != expected {
			t.Fatalf("cursor pixel at %d = %v, want %v", i+3, got, expected)
		}
	}
}

func TestMach64ExpandedSGRAMScanoutAndAliases(t *testing.T) {
	video := newMach64()
	if size := video.register(mach64MemoryControl, false, 0) & 0xf; size != 9 {
		t.Fatalf("expanded SGRAM advertised as MEM_SIZE %d", size)
	}
	video.access(0, 0, 4, true, 0x00112233)
	video.access(0, 0x200000, 4, true, 0x00445566)
	video.access(0, 0xc00000, 4, true, 0x00778899)
	for offset, want := range map[int]uint64{0x800000: 0x00112233, 0xa00000: 0x00445566, 0x400000: 0x00778899} {
		if got, _ := video.access(0, offset, 4, false, 0); got != want {
			t.Fatalf("aperture offset %#x: got %#x, want %#x", offset, got, want)
		}
	}
	// Mac OS X 10.0 programs 1024x768, 32-bit color, at offset 4 KiB.
	words := binary.LittleEndian
	words.PutUint32(video.registers[mach64HTotal:], 0x007f00a3)
	words.PutUint32(video.registers[mach64VTotal:], 0x02ff031f)
	words.PutUint32(video.registers[0x14:], 0x20100200)
	words.PutUint32(video.registers[mach64CRTCGen:], 0x03000600)
	last := 0x1000 + (1024*768-1)*4
	video.access(0, last, 4, true, 0x00abcdef)
	frame, err := video.screen()
	if err != nil {
		t.Fatal(err)
	}
	if got := frame.RGBAAt(1023, 767); got != (color.RGBA{0xab, 0xcd, 0xef, 0xff}) {
		t.Fatalf("last pixel of expanded scanout was %v", got)
	}
}

func TestMach64DisplayEDID(t *testing.T) {
	video := newMach64()
	video.ddc.present = true
	video.ddc.edid[127], video.ddc.edid[0] = 0xa5, 0x36
	pins := func(clock, data bool) {
		var pullLow byte
		if !clock {
			pullLow |= 0x20
		}
		if !data {
			pullLow |= 0x10
		}
		video.register(mach64GPIO+3, true, pullLow)
	}
	readData := func() bool { return video.register(mach64GPIO+1, false, 0)&0x10 != 0 }
	send := func(value byte) {
		t.Helper()
		for mask := byte(0x80); mask != 0; mask >>= 1 {
			data := value&mask != 0
			pins(false, data)
			pins(true, data)
			pins(false, data)
		}
		pins(false, true)
		pins(true, true)
		if readData() {
			t.Fatalf("DDC did not acknowledge %#x", value)
		}
		pins(false, true)
	}
	receive := func(ack bool) byte {
		var result byte
		for range 8 {
			pins(true, true)
			result <<= 1
			if readData() {
				result |= 1
			}
			pins(false, true)
		}
		pins(false, !ack)
		pins(true, !ack)
		pins(false, !ack)
		pins(false, true)
		return result
	}
	pins(true, false) // START
	send(0xa0)
	send(127)
	pins(true, true)
	pins(true, false) // Repeated START
	send(0xa1)
	if first, second := receive(true), receive(false); first != 0xa5 || second != 0x36 {
		t.Fatalf("DDC returned %#x, %#x; want last and first EEPROM bytes", first, second)
	}
}
