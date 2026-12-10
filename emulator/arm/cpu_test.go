package arm

import (
	"encoding/binary"
	"fmt"
	"testing"
)

type testRAM []byte

func (m testRAM) Read(address uint32, width int) (uint32, error) {
	if uint64(address)+uint64(width) > uint64(len(m)) {
		return 0, fmt.Errorf("address %#x out of range", address)
	}
	var data [4]byte
	copy(data[:], m[address:address+uint32(width)])
	return binary.LittleEndian.Uint32(data[:]), nil
}

func (m testRAM) Write(address uint32, width int, value uint32) error {
	if uint64(address)+uint64(width) > uint64(len(m)) {
		return fmt.Errorf("address %#x out of range", address)
	}
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	copy(m[address:], data[:width])
	return nil
}

func TestARMThumbCallAndReturn(t *testing.T) {
	ram := make(testRAM, 512)
	binary.LittleEndian.PutUint32(ram[0x20:], 0xe12fff34) // BLX r4
	binary.LittleEndian.PutUint16(ram[0x40:], 0x2207)     // MOVS r2, #7
	binary.LittleEndian.PutUint16(ram[0x42:], 0x3202)     // ADDS r2, #2
	binary.LittleEndian.PutUint16(ram[0x44:], 0xb504)     // PUSH {r2, lr}
	binary.LittleEndian.PutUint16(ram[0x46:], 0xbd08)     // POP {r3, pc}
	c := New(ram, 0x20)
	c.R[4], c.R[13] = 0x41, 0x100
	for i := 0; i < 5; i++ {
		if err := c.Step(); err != nil {
			t.Fatal(err)
		}
	}
	if c.R[3] != 9 || c.R[13] != 0x100 || c.R[15] != 0x24 || c.CPSR&flagT != 0 {
		t.Fatalf("BLX and POP returned to PC=%#x CPSR=%#x with r3=%d sp=%#x", c.R[15], c.CPSR, c.R[3], c.R[13])
	}
}

func TestARMSignedDSPMultiply(t *testing.T) {
	tests := []struct {
		name                      string
		op, rm, rs, hi, lo        uint32
		resultReg, wantHi, wantLo uint32
		q                         bool
	}{
		{"SMULBB", 0xe16e0382, 0x1234fffd, 0x56780005, 0, 0, 14, 0xfffffff1, 0, false},
		{"SMLABB sets Q on overflow", 0xe1014382, 3, 4, 0, 0x7ffffff8, 1, 0x80000004, 0x7ffffff8, true},
		{"SMLALTB borrows across words", 0xe14143a2, 0xfffe000b, 3, 1, 2, 1, 0, 0xfffffffc, false},
		{"SMULWT", 0xe12103e2, 0xfffe0000, 0x30005, 0, 0, 1, 0xfffffffa, 0, false},
		{"SMLAWB", 0xe1214382, 0x20000, 4, 0, 0xfffffff0, 1, 0xfffffff8, 0xfffffff0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ram := make(testRAM, 4)
			binary.LittleEndian.PutUint32(ram, tt.op)
			c := New(ram, 0)
			c.CPSR |= flagC | flagN
			c.R[1], c.R[2], c.R[3], c.R[4] = tt.hi, tt.rm, tt.rs, tt.lo
			if err := c.Step(); err != nil {
				t.Fatal(err)
			}
			if c.R[tt.resultReg] != tt.wantHi || c.R[4] != tt.wantLo {
				t.Fatalf("result = %#x:%#x, want %#x:%#x", c.R[tt.resultReg], c.R[4], tt.wantHi, tt.wantLo)
			}
			if (c.CPSR&flagQ != 0) != tt.q || c.CPSR&(flagN|flagZ|flagC|flagV) != flagN|flagC {
				t.Fatalf("unexpected CPSR %#x", c.CPSR)
			}
		})
	}
}

func TestARMIRQReturnsThroughSPSR(t *testing.T) {
	ram := make(testRAM, 256)
	binary.LittleEndian.PutUint32(ram[0x18:], 0xe25ef004) // SUBS pc, lr, #4
	c := New(ram, 0x62)
	c.setStatus(modeUser | flagT | flagC)
	c.R[13] = 0xa8
	c.IRQ = true
	if err := c.Step(); err != nil {
		t.Fatal(err)
	}
	if c.R[15] != 0x18 || c.R[14] != 0x66 || c.R[13] != 0 || c.CPSR&31 != modeIRQ {
		t.Fatalf("IRQ entry registers=%#x CPSR=%#x", c.R, c.CPSR)
	}
	c.IRQ = false
	if err := c.Step(); err != nil {
		t.Fatal(err)
	}
	if c.R[15] != 0x62 || c.R[13] != 0xa8 || c.CPSR != modeUser|flagT|flagC {
		t.Fatalf("IRQ return registers=%#x CPSR=%#x", c.R, c.CPSR)
	}
}

func TestARMSectionAndCoarsePagePermissions(t *testing.T) {
	ram := make(testRAM, 128<<10)
	c := New(ram, 0)
	c.control |= 1
	c.table, c.domains = 0x4000, 1
	// Virtual 0x10000000 maps a privileged-RW, user-RO section.
	binary.LittleEndian.PutUint32(ram[0x4400:], 2|2<<10)
	// Virtual 0x20000000 maps a coarse table with four distinct small-page APs.
	binary.LittleEndian.PutUint32(ram[0x4800:], 0x8000|1)
	binary.LittleEndian.PutUint32(ram[0x8000:], 0x10000|3<<4|1<<6|3<<8|3<<10|2)
	tests := []struct {
		address, physical, fault uint32
		write                    bool
	}{
		{0x10001234, 0x1234, 0, false},
		{0x10001234, 0, 13, true},
		{0x20000234, 0x10234, 0, true},
		{0x20000634, 0, 15, false},
		{0x20001234, 0, 7, false},
	}
	for _, tt := range tests {
		physical, fault := c.translate(tt.address, tt.write, true)
		if physical != tt.physical || fault != tt.fault {
			t.Errorf("translate(%#x, write=%v) = (%#x, %#x)", tt.address, tt.write, physical, fault)
		}
	}
}

func TestARMWakeFromMaskedIRQ(t *testing.T) {
	ram := make(testRAM, 256)
	binary.LittleEndian.PutUint32(ram[0x20:], 0xee070f90) // MCR p15, 0, r0, c7, c0, 4
	binary.LittleEndian.PutUint32(ram[0x24:], 0xe3a0102a) // MOV r1, #42
	c := New(ram, 0x20)
	if err := c.Step(); err != nil || !c.Waiting {
		t.Fatalf("WFI = waiting %v, %v", c.Waiting, err)
	}
	c.IRQ = true
	if err := c.Step(); err != nil || c.Waiting || c.R[1] != 42 || c.R[15] != 0x28 {
		t.Fatalf("masked IRQ wake = PC %#x, r1 %d, waiting %v, %v", c.R[15], c.R[1], c.Waiting, err)
	}
}
