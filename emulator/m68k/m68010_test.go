package m68k

import (
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func TestCompareAddressAndBranch(t *testing.T) {
	for _, tt := range []struct {
		name               string
		source, target, pc uint32
		sr                 uint16
	}{
		{"equal", 42, 42, 8, 0x2714},
		{"unsigned borrow", 42, 41, 4, 0x2719},
		{"signed overflow", 1, 0x80000000, 4, 0x2712},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mem := cpu.NewAddressSpace(4096)
			if err := mem.Map(0, []byte{0xb3, 0xc8, 0x67, 0x04}, cpu.Execute); err != nil {
				t.Fatal(err)
			}
			c := New()
			c.a[0], c.a[1] = tt.source, tt.target
			c.sr |= 16
			for i := 0; i < 2; i++ {
				if _, err := c.Step(mem); err != nil {
					t.Fatal(err)
				}
			}
			if c.pc != tt.pc || c.sr != tt.sr {
				t.Fatalf("pc=%#x sr=%#x", c.pc, c.sr)
			}
		})
	}
}

func TestSubroutineFrameAndRegisterSave(t *testing.T) {
	mem := cpu.NewAddressSpace(4096)
	code := []byte{
		0x4e, 0xb9, 0, 0, 0, 8, // JSR $8
		0, 0,
		0x4e, 0x56, 0xff, 0xf8, // LINK A6,#-8
		0x48, 0xd7, 0x40, 0x04, // MOVEM.L D2/A6,(A7)
	}
	if err := mem.Map(0, code, cpu.Execute); err != nil {
		t.Fatal(err)
	}
	if err := mem.Map(0x100, make([]byte, 16), cpu.Read|cpu.Write); err != nil {
		t.Fatal(err)
	}
	c := New()
	c.a[7], c.a[6], c.d[2] = 0x110, 0x33, 0xaabbccdd
	for i := 0; i < 3; i++ {
		effect, err := c.Step(mem)
		if err != nil || (i == 0 && effect != cpu.Call) {
			t.Fatalf("step %d: %v, %v", i, effect, err)
		}
	}
	var frame [16]byte
	if err := mem.ReadMemory(0x100, frame[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	want := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 1, 8, 0, 0, 0, 0x33, 0, 0, 0, 6}
	if frame != want || c.a[7] != 0x100 || c.a[6] != 0x108 || c.pc != 16 {
		t.Fatalf("frame=%x sp=%x fp=%x pc=%x", frame, c.a[7], c.a[6], c.pc)
	}
}

func TestMoveEffectiveAddresses(t *testing.T) {
	// MOVE.B (A7)+,-(A7) uses the updated A7 for the destination. A byte
	// transfer through A7 still steps two bytes. MOVEA.W sign extends.
	mem := cpu.NewAddressSpace(4096)
	code := []byte{0x1f, 0x1f, 0x32, 0x7c, 0xff, 0xfe, 0x14, 0x30, 0x10, 0x01}
	if err := mem.Map(0, code, cpu.Execute); err != nil {
		t.Fatal(err)
	}
	if err := mem.Map(0x100, []byte{0x80, 0x12, 0x34, 0x56}, cpu.Read|cpu.Write); err != nil {
		t.Fatal(err)
	}
	c := New()
	c.a[7], c.a[0], c.d[1] = 0x100, 0x100, 1
	for i := 0; i < 3; i++ {
		if _, err := c.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if c.a[7] != 0x100 || c.a[1] != 0xfffffffe || c.d[2] != 0x34 || c.sr != 0x2700 {
		t.Fatalf("registers %+v", c)
	}
}

func TestArithmeticShiftOverflowAndExtend(t *testing.T) {
	for _, tt := range []struct {
		op            byte
		input, result uint32
		flags         uint16
	}{
		{0xe5, 0x60000000, 0x80000000, 0x1b}, // ASL.L #2: sign changes twice, last bit out is one.
		{0xe4, 0x80000003, 0xe0000000, 0x19}, // ASR.L #2: sign persists.
		{0xe4, 4, 1, 0},
	} {
		mem := cpu.NewAddressSpace(8)
		if err := mem.Map(0, []byte{tt.op, 0x80}, cpu.Execute); err != nil {
			t.Fatal(err)
		}
		c := New()
		c.d[0] = tt.input
		if _, err := c.Step(mem); err != nil {
			t.Fatal(err)
		}
		if c.d[0] != tt.result || c.sr&31 != tt.flags {
			t.Errorf("%02x80(%08x) = %08x, flags %x", tt.op, tt.input, c.d[0], c.sr&31)
		}
	}
}

func TestMoveControlFunctionCode(t *testing.T) {
	mem := cpu.NewAddressSpace(16)
	if err := mem.Map(0, []byte{0x4e, 0x7b, 0x80, 0x00, 0x4e, 0x7a, 0x20, 0x00}, cpu.Execute); err != nil {
		t.Fatal(err)
	}
	c := New()
	c.a[0] = 0xfffffffb
	for i := 0; i < 2; i++ {
		if _, err := c.Step(mem); err != nil {
			t.Fatal(err)
		}
	}
	if c.d[2] != 3 || c.sfc != 3 {
		t.Fatalf("SFC %x D2 %x", c.sfc, c.d[2])
	}
	c.sr = 0
	c.pc = 0
	if _, err := c.Step(mem); err == nil || c.pc != 0 {
		t.Fatal("unprivileged MOVEC did not fault")
	}
}
