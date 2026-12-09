package m68k

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tinyrange/trex/emulator/cpu"
)

func Test68040CrossPageAccessUpdatesDescriptors(t *testing.T) {
	memory := cpu.NewAddressSpace(0x10000)
	if err := memory.Map(0, make([]byte, 0x10000), cpu.Read|cpu.Write); err != nil {
		t.Fatal(err)
	}
	put := func(address uint32, value uint32) {
		t.Helper()
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], value)
		if err := memory.WriteMemory(uint64(address), data[:]); err != nil {
			t.Fatal(err)
		}
	}
	get := func(address uint32) uint32 {
		t.Helper()
		var data [4]byte
		if err := memory.ReadMemory(uint64(address), data[:], cpu.Read); err != nil {
			t.Fatal(err)
		}
		return binary.BigEndian.Uint32(data[:])
	}

	const virtual = 0x23456ffe
	root := uint32(0x200 | virtual>>25*4)
	pointer := uint32(0x400 | (virtual>>18&0x7f)*4)
	page := uint32(0x600 | (virtual>>12&0x3f)*4)
	put(root, 0x402)
	put(pointer, 0x602)
	put(page, 0x3001)
	put(page+4, 0x9001)
	p := New68040()
	p.mmu.tc, p.mmu.srp = 0x8000, 0x200
	translated := translated040{physical: memory, cpu: p}

	if err := translated.CheckMemory(virtual, 4, cpu.Write); err != nil {
		t.Fatal(err)
	}
	if get(page) != 0x3001 || get(page+4) != 0x9001 {
		t.Fatal("preflight changed page descriptors")
	}
	data := []byte{0x21, 0x43, 0x65, 0x87}
	if err := translated.WriteMemory(virtual, data); err != nil {
		t.Fatal(err)
	}
	if get(0x3ffc) != 0x2143 || get(0x9000) != 0x65870000 {
		t.Fatal("write did not cross the physically discontiguous pages")
	}
	if get(root) != 0x40a || get(pointer) != 0x60a || get(page) != 0x3019 || get(page+4) != 0x9019 {
		t.Fatal("write did not set used and modified descriptors")
	}
	var roundTrip [4]byte
	if err := translated.ReadMemory(virtual, roundTrip[:], cpu.Read); err != nil || !bytes.Equal(roundTrip[:], data) {
		t.Fatalf("read returned %x, error %v", roundTrip, err)
	}
	put(page+4, 0x9005)
	var fault *BusError
	if err := translated.WriteMemory(virtual, []byte{1, 2, 3, 4}); !errors.As(err, &fault) || fault.Address != virtual+2 || !fault.Translation || fault.Read {
		t.Fatalf("expected a write protection fault at the second page, got %v", err)
	}
	p.dfc = 5
	p.testTranslation040(translated, virtual+2, false)
	if p.mmu.status != 0x9005 || get(page+4)&0x10 != 0 {
		t.Fatalf("supervisor PTESTW of a read-only page: MMUSR %x, page %x", p.mmu.status, get(page+4))
	}
	p.dfc = 1
	p.testTranslation040(translated, virtual+2, true)
	if p.mmu.status != 0 {
		t.Fatalf("user PTESTR should use the user table: MMUSR %x", p.mmu.status)
	}
}

func TestMOVEPUsesAlternateByteLanes(t *testing.T) {
	memory := cpu.NewAddressSpace(1024)
	program := make([]byte, 1024)
	copy(program, []byte{
		0x01, 0xc8, 0xff, 0xff, // MOVEP.L D0,-1(A0)
		0x03, 0x08, 0, 3, // MOVEP.W 3(A0),D1
	})
	if err := memory.Map(0, program, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.d[0], p.d[1] = 0x101, 0x23456789, 0xabcdef01
	sr := p.sr
	for range 2 {
		if _, err := p.Step(memory); err != nil {
			t.Fatal(err)
		}
	}
	var output [8]byte
	if err := memory.ReadMemory(0x100, output[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if output != [8]byte{0x23, 0, 0x45, 0, 0x67, 0, 0x89, 0} || p.d[1] != 0xabcd6789 || p.sr != sr {
		t.Fatalf("memory %x, D1 %08x, SR %04x", output, p.d[1], p.sr)
	}
}

func TestMOVE16AlignsTransferButPreservesRegisterLowBits(t *testing.T) {
	memory := cpu.NewAddressSpace(1024)
	program := make([]byte, 1024)
	copy(program, []byte{0xf6, 0x20, 0x90, 0, 0xf6, 0x21, 0x90, 0})
	line := []byte("0123456789abcdef")
	copy(program[0x100:], line)
	if err := memory.Map(0, program, cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	p := New68040()
	p.a[0], p.a[1] = 0x10b, 0x207
	for range 2 {
		if _, err := p.Step(memory); err != nil {
			t.Fatal(err)
		}
	}
	var output [16]byte
	if err := memory.ReadMemory(0x200, output[:], cpu.Read); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output[:], line) || p.a[0] != 0x11b || p.a[1] != 0x227 || p.pc != 8 {
		t.Fatalf("MOVE16 copied %q, A0 %x, A1 %x, PC %x", output, p.a[0], p.a[1], p.pc)
	}
}
