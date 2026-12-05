package uefi

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/tinyrange/trex/emulator/cpu"
)

func TestTimerEventsAndWaitForEvent(t *testing.T) {
	data, err := io.ReadAll(fixture(t, 0x000000c3))
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(data[0x84:], 0x8664)
	memory := cpu.NewAddressSpace(16 << 20)
	if err = memory.Map(ramBase, make([]byte, 16<<20), cpu.Read|cpu.Write|cpu.Execute); err != nil {
		t.Fatal(err)
	}
	var slept time.Duration
	fw, err := NewFirmware(io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data))), FirmwareOptions{Options: Options{MemoryBase: ramBase, Memory: 16 << 20, TimeUnix: 1704067200},
		Stall: func(d time.Duration) error { slept += d; return nil }, Architecture: "amd64", Memory: memory, Gate: func(uint64) []byte { return []byte{0xe6, 0xf6, 0xc3, 0xcc} }, Clock: func() (uint64, uint64) { return 2500, 1000 }})
	if err != nil {
		t.Fatal(err)
	}
	m := fw.machine
	call := func(name string, a [10]uint64) uint64 {
		t.Helper()
		for address, n := range m.services {
			if n == name {
				status, err := fw.Call(address, a)
				if err != nil {
					t.Fatal(err)
				}
				return status
			}
		}
		t.Fatal("missing", name)
		return 0
	}
	scratch := fw.Entry().Stack - 8192
	read := func(address uint64) uint64 {
		var b [8]byte
		if err := memory.ReadMemory(address, b[:], cpu.Read); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint64(b[:])
	}
	if status := call("CreateEvent", [10]uint64{evtTimer, 8, 0, 0, scratch}); status != 0 {
		t.Fatalf("CreateEvent %#x", status)
	}
	timer := read(scratch)
	if status := call("CheckEvent", [10]uint64{timer}); status != notReady {
		t.Fatalf("unarmed timer: %#x", status)
	}
	// 0.5 s relative timer, waited on together with keyboard input.
	if status := call("SetTimer", [10]uint64{timer, timerRelative, 5000000}); status != 0 {
		t.Fatalf("SetTimer %#x", status)
	}
	list := scratch + 64
	if err := memory.WriteMemory(list, binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, fw.keyEvent()), timer)); err != nil {
		t.Fatal(err)
	}
	if status := call("WaitForEvent", [10]uint64{2, list, scratch + 8}); status != 0 || read(scratch+8) != 1 {
		t.Fatalf("WaitForEvent %#x index %d", status, read(scratch+8))
	}
	if slept != 500*time.Millisecond {
		t.Fatalf("waited %v, want the timer's 500ms", slept)
	}
	// A periodic timer signals again after each period.
	call("SetTimer", [10]uint64{timer, timerPeriodic, 1000000})
	call("Stall", [10]uint64{250000})
	if status := call("CheckEvent", [10]uint64{timer}); status != 0 {
		t.Fatalf("periodic timer after its period: %#x", status)
	}
	if status := call("CheckEvent", [10]uint64{timer}); status != notReady {
		t.Fatalf("CheckEvent did not clear the signal: %#x", status)
	}
	if status := call("CloseEvent", [10]uint64{timer}); status != 0 {
		t.Fatalf("CloseEvent %#x", status)
	}
	if status := call("CheckEvent", [10]uint64{timer}); status != invalidParameter {
		t.Fatalf("closed event still answers: %#x", status)
	}
}
