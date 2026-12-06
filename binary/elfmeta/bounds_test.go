package elfmeta

import (
	"debug/elf"
	"encoding/binary"
	"testing"
)

func TestProgramHeadersOnlyValidatesSegmentsWithoutSectionNames(t *testing.T) {
	b := make([]byte, 0x100)
	copy(b, "\x7fELF\x01\x02\x01")
	order := binary.BigEndian
	order.PutUint16(b[16:], uint16(elf.ET_EXEC))
	order.PutUint16(b[18:], 30)
	order.PutUint32(b[20:], 1)
	order.PutUint32(b[24:], 0x80008000)
	order.PutUint32(b[28:], 52)
	order.PutUint32(b[32:], 0x80)
	order.PutUint32(b[36:], 0x10001001)
	order.PutUint16(b[40:], 52)
	order.PutUint16(b[42:], 32)
	order.PutUint16(b[44:], 1)
	order.PutUint16(b[46:], 40)
	order.PutUint16(b[48:], 2)
	order.PutUint16(b[50:], 1)
	order.PutUint32(b[52:], uint32(elf.PT_LOAD))
	order.PutUint32(b[56:], 0xe0)
	order.PutUint32(b[60:], 0x80008000)
	order.PutUint32(b[64:], 0x8000)
	order.PutUint32(b[68:], 0x10)
	order.PutUint32(b[72:], 0x20)
	order.PutUint32(b[76:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint32(b[80:], 4)
	order.PutUint32(b[0x80+40+4:], uint32(elf.SHT_PROGBITS))

	if _, err := Open(input(b), Options{}); err == nil {
		t.Fatal("symbol reader accepted an invalid section-name table")
	}
	options := Options{ProgramHeadersOnly: true}
	image, err := Open(input(b), options)
	if err != nil {
		t.Fatal(err)
	}
	if image.Class != elf.ELFCLASS32 || image.Flags != 0x10001001 || image.Entry != 0x80008000 ||
		image.Machine != 30 || len(image.Segments) != 1 || len(image.Symbols) != 0 {
		t.Fatalf("unexpected image: %+v", image)
	}
	want := elf.ProgHeader{
		Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_X, Off: 0xe0, Vaddr: 0x80008000, Paddr: 0x8000,
		Filesz: 0x10, Memsz: 0x20, Align: 4,
	}
	if image.Segments[0] != want {
		t.Fatalf("segment = %+v, want %+v", image.Segments[0], want)
	}
	order.PutUint32(b[68:], 0x21)
	if _, err := Open(input(b), options); err == nil {
		t.Fatal("program-header reader accepted an out-of-bounds load segment")
	}
}

func TestDynamicSymbolsAndUnrelatedCompressedDebugSections(t *testing.T) {
	b := fixture(binary.LittleEndian)
	// Dynamic symbols have the same ELF64 layout. Compressed PROGBITS debug
	// data is irrelevant to metadata inspection and must not be inflated.
	binary.LittleEndian.PutUint32(b[0x2c0+4:], 11)
	binary.LittleEndian.PutUint64(b[0x240+8:], 0x800)
	binary.LittleEndian.PutUint64(b[0x240+32:], 32)
	binary.LittleEndian.PutUint32(b[0x100:], 1) // ELF compression header, zlib.
	binary.LittleEndian.PutUint64(b[0x108:], 1<<40)
	binary.LittleEndian.PutUint64(b[0x110:], 1)
	image, err := Open(input(b), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(image.Symbols) != 2 || !image.Symbols[0].Dynamic || !image.Symbols[1].Dynamic || image.Symbols[0].Name != "work" {
		t.Fatal("dynamic projection", image.Symbols)
	}
}

func TestExpandedNameBudgetAndInvalidSectionAreRejected(t *testing.T) {
	for _, modify := range []func([]byte){
		func(b []byte) { binary.LittleEndian.PutUint16(b[0x198+6:], 5) },
		func(b []byte) { binary.LittleEndian.PutUint16(b[0x198+6:], 0xffff) },
	} {
		b := fixture(binary.LittleEndian)
		modify(b)
		if _, err := Open(input(b), Options{}); err == nil {
			t.Fatal("invalid symbol section accepted")
		}
	}
	b := fixture(binary.LittleEndian)
	// The stored string tables fit, but repeated aliases must not expand
	// output names beyond the independently configured byte bound.
	for i := 0x121; i < 0x12b; i++ {
		b[i] = 'x'
	}
	b[0x12b] = 0
	binary.LittleEndian.PutUint32(b[0x198:], 1)
	binary.LittleEndian.PutUint32(b[0x1b0:], 1)
	// Ten-character names repeated at five symbols exceed 45 bytes.
	binary.LittleEndian.PutUint64(b[0x2c0+32:], 144)
	copy(b[0x1c8:0x1e0], b[0x198:0x1b0])
	// Extend table into padding before headers using a separate relocation.
	expanded := make([]byte, len(b)+144)
	copy(expanded, b)
	copy(expanded[0x340:], b[0x180:0x1c8])
	for at := 0x388; at < 0x3d0; at += 24 {
		copy(expanded[at:at+24], b[0x198:0x1b0])
	}
	binary.LittleEndian.PutUint64(expanded[0x2c0+24:], 0x340)
	if _, err := Open(input(expanded), Options{MaximumStringBytes: 45}); err == nil {
		t.Fatal("expanded names exceeded bound")
	}
}
