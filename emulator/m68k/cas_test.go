package m68k

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func Test68040CASLongUpdatesMemoryOrCompareRegister(t *testing.T) {
	memory := cpu.NewAddressSpace(1024)
	data := make([]byte, 1024)
	copy(data, []byte{0x0e, 0xd0, 0, 0x81, 0x0e, 0xd0, 0, 0x81}) // CAS.L D1,D2,(A0)
	binary.BigEndian.PutUint32(data[0x100:], 0x12345678)
	if err := memory.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.d[1], p.d[2] = 0x100, 0x12345678, 0x6789abcd
	if _, err := p.Step(memory); err != nil || p.sr&4 == 0 {
		t.Fatalf("matching CAS: SR %#x, error %v", p.sr, err)
	}
	if _, err := p.Step(memory); err != nil || p.sr&4 != 0 || p.d[1] != 0x6789abcd {
		t.Fatalf("non-matching CAS: D1 %#x, SR %#x, error %v", p.d[1], p.sr, err)
	}
	var value [4]byte
	if err := memory.ReadMemory(0x100, value[:], cpu.Read); err != nil || binary.BigEndian.Uint32(value[:]) != 0x6789abcd {
		t.Fatalf("CAS destination %x, error %v", value, err)
	}
}

func Test68040CAS2LongComparesBothOperands(t *testing.T) {
	const address = 0x100
	memory := cpu.NewAddressSpace(1024)
	data := make([]byte, 1024)
	// CAS2.L D1:D2,D3:D4,(A0):(A1)
	instruction := []byte{0x0e, 0xfc, 0x80, 0xc1, 0x91, 0x02}
	copy(data, instruction)
	copy(data[len(instruction):], instruction)
	binary.BigEndian.PutUint32(data[address:], 3)
	binary.BigEndian.PutUint32(data[address+4:], 5)
	if err := memory.Map(0, data, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.a[1] = address, address+4
	p.d[1], p.d[2], p.d[3], p.d[4] = 3, 4, 7, 11
	if _, err := p.Step(memory); err != nil || p.sr&4 != 0 || p.d[1] != 3 || p.d[2] != 5 {
		t.Fatalf("second comparison failed: SR=%x D1:D2=%x:%x error=%v", p.sr, p.d[1], p.d[2], err)
	}
	var actual [8]byte
	if err := memory.ReadMemory(address, actual[:], cpu.Read); err != nil || binary.BigEndian.Uint64(actual[:]) != 3<<32|5 {
		t.Fatalf("failed pair wrote new values: %x, %v", actual, err)
	}
	if _, err := p.Step(memory); err != nil || p.sr&4 == 0 {
		t.Fatalf("matching CAS2: SR=%x error=%v", p.sr, err)
	}
	if err := memory.ReadMemory(address, actual[:], cpu.Read); err != nil || binary.BigEndian.Uint64(actual[:]) != 7<<32|11 {
		t.Fatalf("matching pair: %x, %v", actual, err)
	}
}
