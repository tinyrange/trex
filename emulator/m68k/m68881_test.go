package m68k

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func Test68881ProbeAndIdleFrame(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	code := make([]byte, 4096)
	copy(code, []byte{0xf2, 0x80, 0, 0, 0xf3, 0x27, 0xf3, 0x5f}) // FNOP; FSAVE -(SP); FRESTORE (SP)+
	if err := mem.Map(0, code, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68020()
	p.Enable68881()
	p.a[7] = 0x400
	for range 2 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if p.pc != 6 || p.a[7] != 0x400-28 {
		t.Fatalf("idle save: PC=%x SP=%x", p.pc, p.a[7])
	}
	var frame [28]byte
	if err := mem.ReadMemory(uint64(p.a[7]), frame[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(frame[:]) != 0x1f180000 {
		t.Fatalf("incorrect idle frame: %x", frame)
	}
	if _, err := p.Step(mem); err != nil {
		t.Fatal(err)
	}
	if p.pc != 8 || p.a[7] != 0x400 {
		t.Fatalf("idle restore: PC=%x SP=%x", p.pc, p.a[7])
	}
}

func Test68881ContextRegisterRoundTrip(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	code := make([]byte, 4096)
	copy(code, []byte{
		0xf2, 0x27, 0xe0, 0x81, // FMOVEM.X FP0/FP7,-(SP)
		0xf2, 0x27, 0xbc, 0x00, // FMOVEM.L FPCR/FPSR/FPIAR,-(SP)
		0xf2, 0x1f, 0x9c, 0x00, // FMOVEM.L (SP)+,FPCR/FPSR/FPIAR
		0xf2, 0x1f, 0xd0, 0x81, // FMOVEM.X (SP)+,FP0/FP7
	})
	if err := mem.Map(0, code, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68020()
	p.Enable68881()
	p.a[7] = 0x400
	p.fpu.data[0] = [12]byte{0x3f, 0xff, 0, 0, 0x80}
	p.fpu.data[7] = [12]byte{0xc0, 0, 0, 0, 0x80}
	p.fpu.control = [3]uint32{0x40, 0x08000000, 0x1024}
	initial := p.fpu
	for range 2 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	p.fpu.data = [8][12]byte{}
	p.fpu.control = [3]uint32{}
	for range 2 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if p.a[7] != 0x400 || p.fpu.data != initial.data || p.fpu.control != initial.control {
		t.Fatalf("FPU register round trip failed: %#v SP=%#x", p.fpu, p.a[7])
	}
}

func Test68040MoveExtendedThroughStack(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	data := make([]byte, 4096)
	copy(data, []byte{
		0xf2, 0x1f, 0x48, 0x80, // FMOVE.X (SP)+,FP1
		0xf2, 0x00, 0x05, 0x00, // FMOVE.X FP1,FP2
		0xf2, 0x27, 0x69, 0x00, // FMOVE.X FP2,-(SP)
	})
	value := [12]byte{0xbf, 0xff, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}
	copy(data[0x400:], value[:])
	if err := mem.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[7] = 0x400
	for range 3 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if p.a[7] != 0x400 || p.fpu.data[2] != value || p.fpu.control[1]>>24 != 8 || p.fpu.control[2] != 8 {
		t.Fatalf("extended transfer: SP=%#x, FP2=%x, control=%x", p.a[7], p.fpu.data[2], p.fpu.control)
	}
	var actual [12]byte
	if err := mem.ReadMemory(0x400, actual[:], cpu.Read); err != nil || actual != value {
		t.Fatalf("extended result %x, want %x: %v", actual, value, err)
	}
}

func Test68040ExtendedSubtractionKeepsLowSignificandBits(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	data := make([]byte, 4096)
	copy(data, []byte{
		0xf2, 0x1f, 0x48, 0x80, // FMOVE.X (SP)+,FP1
		0xf2, 0x3c, 0x44, 0xa8, 0x5f, 0x80, 0, 0, // FSUB.S #2^64,FP1
		0xf2, 0x3c, 0x44, 0xb8, 0xdf, 0, 0, 0, // FCMP.S #-2^63,FP1
		0xf2, 0x8e, 0, 4, // FBNE.W past the next word
		0x4a, 0xfc, // ILLEGAL, executed only on equality
	})
	initial := [12]byte{0x40, 0x3e, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 3}
	copy(data[0x400:], initial[:])
	if err := mem.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[7] = 0x400
	for range 4 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	expected := [12]byte{0xc0, 0x3d, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa}
	if p.pc != 26 || p.fpu.data[1] != expected || p.fpu.control[1]>>24 != 0 {
		t.Fatalf("subtraction and compare: PC=%#x, FP1=%x, FPSR=%x", p.pc, p.fpu.data[1], p.fpu.control[1])
	}
}

func Test68040FloatingStoreRoundsInGuestDirection(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	data := make([]byte, 4096)
	copy(data, []byte{
		0xf2, 0x10, 0x64, 0x00, // FMOVE.S FP0,(A0)
		0xf2, 0x11, 0x74, 0x00, // FMOVE.D FP0,(A1)
	})
	if err := mem.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.a[1] = 0x100, 0x104
	p.fpu.data[0] = [12]byte{0x3f, 0xff, 0, 0, 0x80, 0, 0, 0x80} // 1 + 2^-24
	p.fpu.control = [3]uint32{0x30, 0x08000000, 0}               // Round toward +infinity.
	if _, err := p.Step(mem); err != nil {
		t.Fatal(err)
	}
	if p.fpu.control[1] != 0x08000208 {
		t.Fatalf("single FPSR = %#x", p.fpu.control[1])
	}
	if _, err := p.Step(mem); err != nil {
		t.Fatal(err)
	}
	var actual [12]byte
	if err := mem.ReadMemory(0x100, actual[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(actual[:]) != 0x3f800001 || binary.BigEndian.Uint64(actual[4:]) != 0x3ff0000010000000 {
		t.Fatalf("floating stores = %x", actual)
	}
	if p.fpu.control[1] != 0x08000008 {
		t.Fatalf("double FPSR = %#x", p.fpu.control[1])
	}
}

func Test68040FINTRZIgnoresRoundingAndStoresInteger(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	data := make([]byte, 4096)
	copy(data, []byte{
		0xf2, 0x10, 0x48, 0x03, // FINTRZ.X (A0),FP0
		0xf2, 0x01, 0x70, 0x00, // FMOVE.W FP0,D1
	})
	copy(data[0x100:], []byte{0xc0, 0x00, 0, 0, 0xe0}) // -3.5
	if err := mem.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.d[1], p.fpu.control[0] = 0x100, 0x12340000, 0x20
	for range 2 {
		if _, err := p.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if p.d[1] != 0x1234fffd || p.fpu.control[1] != 0x08000008 {
		t.Fatalf("FINTRZ result = %#x, FPSR = %#x", p.d[1], p.fpu.control[1])
	}
}
