package sun2

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/m68k"
)

func TestMovesSelectsControlSpace(t *testing.T) {
	ram := cpu.NewAddressSpace(1024)
	if err := ram.Map(0, make([]byte, 256), cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	// Put a data word at the same address as the control-space latch.
	if err := ram.WriteMemory(14, []byte{0x12, 0x34}); err != nil {
		t.Fatal(err)
	}
	code := []byte{
		0x4e, 0x7b, 0x10, 0x00, // MOVEC D1,SFC
		0x0e, 0x78, 0x00, 0x00, 0x00, 0x0e, // MOVES.W ($e).W,D0
		0x4e, 0x7b, 0x20, 0x00, // MOVEC D2,SFC
		0x0e, 0x78, 0x30, 0x00, 0x00, 0x0e, // MOVES.W ($e).W,D3
	}
	if err := ram.WriteMemory(64, code); err != nil {
		t.Fatal(err)
	}
	m := m68k.New()
	m.SetPC(64)
	m.SetRegister("d0", 0xabcd0000)
	m.SetRegister("d1", 3)
	m.SetRegister("d2", 5)
	b := Bus{Memory: ram, mmu: controlSpace{enable: 0xf1}}
	b.mmu.initialize()
	b.mmu.mapPage(0, 0)
	for i := 0; i < 4; i++ {
		if _, err := m.Step(&b); err != nil {
			t.Fatal(err)
		}
	}
	d0, _ := m.Register("d0")
	d3, _ := m.Register("d3")
	if d0 != 0xabcd00f1 || d3 != 0x1234 {
		t.Fatalf("FC_MAP=%x FC_SD=%x", d0, d3)
	}
}

func TestPageMapGroupsSharedAcrossContexts(t *testing.T) {
	b := Bus{}
	write := func(address uint32, p ...byte) {
		t.Helper()
		if err := b.WriteFunctionCode(3, address, p); err != nil {
			t.Fatal(err)
		}
	}
	check := func(address uint32, want ...byte) {
		t.Helper()
		p := make([]byte, len(want))
		if err := b.ReadFunctionCode(3, address, p); err != nil || !bytes.Equal(p, want) {
			t.Fatalf("addr %x got %x want %x: %v", address, p, want, err)
		}
	}
	write(7, 1)
	write(0x8005, 17)
	write(0x9000, 0xf0, 0, 0, 3)
	write(7, 2)
	check(0x8005, 0)
	write(0x10005, 17)
	check(0x11000, 0xf0, 0, 0, 3)
	write(0x10005, 18)
	check(0x11000, 0, 0, 0, 0)
	write(7, 1)
	check(0x9000, 0xf0, 0, 0, 3)
}

func TestMMUInstructionAndDataRemap(t *testing.T) {
	ram := cpu.NewAddressSpace(3 * pageSize)
	b := Bus{Memory: ram}
	b.mmu.initialize()
	data := make([]byte, 3*pageSize)
	copy(data[2*pageSize:], []byte{0x70, 0x2a}) // MOVEQ #42,D0
	if err := b.MapMemory(ram, 0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	// Select a new user context. Its first virtual page aliases physical page 2.
	if err := b.WriteFunctionCode(3, 7, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteFunctionCode(3, 5, []byte{200}); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteFunctionCode(3, 0, []byte{0xee, 0, 0, 2}); err != nil {
		t.Fatal(err)
	}
	proc := m68k.New()
	proc.SetRegister("sr", 0)
	if _, err := proc.Step(&b); err != nil {
		t.Fatal(err)
	}
	d0, _ := proc.Register("d0")
	if d0 != 42 {
		t.Fatalf("instruction fetched from wrong frame: D0=%d", d0)
	}
	if err := b.WriteMemory(42, []byte{99}); err != nil {
		t.Fatal(err)
	}
	var value [1]byte
	if err := b.ReadFunctionCode(5, 2*pageSize+42, value[:]); err != nil || value[0] != 99 {
		t.Fatal("physical alias", value, err)
	}
	var pte [4]byte
	if err := b.ReadFunctionCode(3, 0, pte[:]); err != nil || pte != [4]byte{0xee, 0x30, 0, 2} {
		t.Fatal("reference and modified bits", pte, err)
	}
	// An invalid next page must fault before the first byte is changed.
	if err := b.WriteMemory(pageSize-1, []byte{7, 8}); err == nil {
		t.Fatal("unmapped cross-page write succeeded")
	}
	if err := b.ReadFunctionCode(5, 3*pageSize-1, value[:]); err != nil || value[0] != 0 {
		t.Fatal("partial write", value, err)
	}
	if err := b.WriteFunctionCode(3, 0, []byte{0xd8, 0, 0, 2}); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteMemory(42, []byte{77}); err == nil {
		t.Fatal("wrote a read-only user page")
	}
}

func TestMultibusIDPROM(t *testing.T) {
	b := Bus{}
	b.mmu.initialize()
	var id [32]byte
	for i := range id {
		if err := b.ReadFunctionCode(3, uint32(i)*pageSize+8, id[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	var checksum byte
	for _, v := range id[:16] {
		checksum ^= v
	}
	if id[0] != 1 || id[1] != 1 || id[2]&3 != 2 || checksum != 0 {
		t.Fatalf("invalid Multibus IDPROM: %x", id)
	}
	if err := b.WriteFunctionCode(3, 8, []byte{0}); err == nil {
		t.Fatal("IDPROM accepted write")
	}
}
