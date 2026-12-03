package sun2

import (
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/m68k"
)

func TestTimerInterruptAndReturnToUser(t *testing.T) {
	ram := cpu.NewAddressSpace(2 * pageSize)
	b := Bus{Memory: ram}
	b.mmu.initialize()
	data := make([]byte, 2*pageSize)
	// Vector 29 points to an RTE in supervisor RAM.
	data[29*4+2] = 1
	data[0x100], data[0x101] = 0x4e, 0x73
	if err := b.MapMemory(ram, 0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	c := m68k.New()
	c.SetPC(0x8000)
	c.SetRegister("a7", 0x800)
	c.SetRegister("sr", 0)
	c.SetRegister("a7", 0x900)
	for _, w := range []struct {
		addr  uint64
		value uint16
	}{
		{timerBase + 2, 0xff02}, {timerBase, 0xc22}, {timerBase + 2, 0xff0a}, {timerBase, 2}, {timerBase + 2, 0xff22},
	} {
		if err := b.WriteMemory(w.addr, []byte{byte(w.value >> 8), byte(w.value)}); err != nil {
			t.Fatal(err)
		}
	}
	b.timer.advance(31)
	if b.timer.pending {
		t.Fatal("timer fired early")
	}
	if _, err := c.Step(&b); err != nil || c.PC() != 0x100 {
		t.Fatalf("interrupt dispatch pc=%#x err=%v", c.PC(), err)
	}
	sp, _ := c.Register("a7")
	sr, _ := c.Register("sr")
	if sp != 0x7f8 || sr != 0x2500 {
		t.Fatalf("exception sp=%#x sr=%#x", sp, sr)
	}
	if err := b.WriteMemory(timerBase+2, []byte{0xff, 0xe2}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(&b); err != nil {
		t.Fatal(err)
	}
	sp, _ = c.Register("a7")
	sr, _ = c.Register("sr")
	if c.PC() != 0x8000 || sp != 0x900 || sr != 0 || !b.userMode {
		t.Fatalf("return pc=%#x sp=%#x sr=%#x user=%v", c.PC(), sp, sr, b.userMode)
	}
}
