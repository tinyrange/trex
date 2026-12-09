package m68k

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

type faultingMemory struct{ *cpu.AddressSpace }

func (m faultingMemory) ReadMemory(address uint64, dst []byte, access cpu.Access) error {
	if address == 0x10000 {
		return &BusError{Address: uint32(address), Read: true, FunctionCode: 5, Size: len(dst)}
	}
	return m.AddressSpace.ReadMemory(address, dst, access)
}

func Test68020DataFaultUsesLongFrame(t *testing.T) {
	m := faultingMemory{cpu.NewAddressSpace(4096)}
	data := make([]byte, 4096)
	binary.BigEndian.PutUint32(data[8:], 0x80)
	copy(data[0x10:], []byte{0x10, 0x39, 0, 1, 0, 0}) // MOVE.B $10000,D0
	copy(data[0x80:], []byte{0x4e, 0x73})             // RTE
	if err := m.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68020()
	p.pc, p.a[7] = 0x10, 0x400
	if _, err := p.Step(m); err != nil {
		t.Fatal(err)
	}
	var frame [92]byte
	if p.pc != 0x80 || p.a[7] != 0x400-92 {
		t.Fatalf("exception did not stack a 92-byte frame: PC=%x SP=%x", p.pc, p.a[7])
	}
	if err := m.ReadMemory(uint64(p.a[7]), frame[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(frame[6:]) != 0xb008 || binary.BigEndian.Uint32(frame[16:]) != 0x10000 {
		t.Fatalf("wrong data fault frame: %x", frame[:20])
	}
	if _, err := p.Step(m); err != nil {
		t.Fatal(err)
	}
	if p.pc != 0x10 || p.a[7] != 0x400 {
		t.Fatalf("return from data fault: PC=%x SP=%x", p.pc, p.a[7])
	}
}

func TestRTDDeallocatesArguments(t *testing.T) {
	m := cpu.NewAddressSpace(4096)
	data := make([]byte, 4096)
	copy(data, []byte{0x4e, 0x74, 0, 6}) // RTD #6
	binary.BigEndian.PutUint32(data[0x400:], 0x246)
	if err := m.Map(0, data, cpu.Read|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68020()
	p.a[7] = 0x400
	effect, err := p.Step(m)
	if err != nil || effect != cpu.Return || p.pc != 0x246 || p.a[7] != 0x40a {
		t.Fatalf("RTD: effect=%v err=%v PC=%x SP=%x", effect, err, p.pc, p.a[7])
	}
}

func Test68040CHKWordSavesNextPCAndInstructionAddress(t *testing.T) {
	memory := cpu.NewAddressSpace(1024)
	data := make([]byte, 1024)
	binary.BigEndian.PutUint32(data[6*4:], 0x200)
	copy(data[0x100:], []byte{0x43, 0xbc, 0, 0xff}) // CHK.W #255,D1
	copy(data[0x200:], []byte{0x4e, 0x73})          // RTE
	if err := memory.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.pc, p.a[7], p.d[1] = 0x100, 0x400, 0x1234ffff
	if _, err := p.Step(memory); err != nil {
		t.Fatal(err)
	}
	var frame [12]byte
	if err := memory.ReadMemory(uint64(p.a[7]), frame[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if p.pc != 0x200 || binary.BigEndian.Uint16(frame[:])&8 == 0 ||
		binary.BigEndian.Uint32(frame[2:]) != 0x104 || binary.BigEndian.Uint16(frame[6:]) != 0x2018 ||
		binary.BigEndian.Uint32(frame[8:]) != 0x100 {
		t.Fatalf("unexpected CHK exception PC %#x, frame %x", p.pc, frame)
	}
	if _, err := p.Step(memory); err != nil || p.pc != 0x104 || p.a[7] != 0x400 {
		t.Fatalf("CHK exception return PC %#x SP %#x error %v", p.pc, p.a[7], err)
	}
}
