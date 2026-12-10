package pl011

import (
	"bytes"
	"testing"
)

func TestPolledFIFOAndLoopback(t *testing.T) {
	var output []byte
	u := New(0x20010000, func(b byte) error { output = append(output, b); return nil })
	read := func(off uint64) uint64 {
		t.Helper()
		v, e := u.Read(u.Base+off, 4)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	write := func(off, value uint64) {
		t.Helper()
		if e := u.Write(u.Base+off, 4, value); e != nil {
			t.Fatal(e)
		}
	}
	if read(0x18) != 0x90 || read(0xfe0) != 0x11 {
		t.Fatal("wrong reset flags or PL011 identity")
	}
	write(0, 'X')
	if len(output) != 0 {
		t.Fatal("transmitted with UART disabled")
	}
	write(0x30, 0x301)
	write(0, 'A')
	if !bytes.Equal(output, []byte("A")) {
		t.Fatal(output)
	}
	if e := u.Receive([]byte("BC")); e != nil {
		t.Fatal(e)
	}
	if read(0x18)&0x10 != 0 || read(0) != 'B' || read(0) != 'C' || read(0x18)&0x10 == 0 {
		t.Fatal("FIFO receive state")
	}
	write(0x30, 0x381)
	write(0, 'D')
	if read(0) != 'D' || len(output) != 1 {
		t.Fatal("loopback escaped to external transmitter")
	}
	if e := u.Receive(make([]byte, 32)); e != nil {
		t.Fatal(e)
	}
	if read(0x18)&0x40 == 0 || u.Receive([]byte{1}) == nil {
		t.Fatal("FIFO full state")
	}
	write(0, 'E')
	if u.InputCapacity() != 0 || read(0) != 0 || len(output) != 1 {
		t.Fatal("loopback must preserve queued bytes and disconnect external input")
	}
	write(0x30, 0x301)
	if u.InputCapacity() != 1 {
		t.Fatal("external input did not resume when loopback ended")
	}
	if u.Contains(^uint64(0), 4) || u.Contains(u.Base+1, 4) || u.Contains(u.Base, 8) {
		t.Fatal("accepted invalid MMIO range")
	}
	if e := u.Write(u.Base+0x38, 4, 1); e == nil {
		t.Fatal("silently accepted unsupported interrupts")
	}
}

func TestInterruptMaskAndReceiveTimeout(t *testing.T) {
	u := New(0x1000, nil)
	var levels []bool
	u.IRQ = func(level bool) error { levels = append(levels, level); return nil }
	write := func(off, value uint64) {
		t.Helper()
		if err := u.Write(u.Base+off, 4, value); err != nil {
			t.Fatal(err)
		}
	}
	read := func(off uint64) uint64 {
		t.Helper()
		got, err := u.Read(u.Base+off, 4)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	write(0x30, 0x301)
	write(0x2c, 0x10) // Enable FIFO.
	write(0x24, 1)
	write(0x38, rxIRQ|rxTimeoutIRQ)
	if err := u.Receive([]byte{'A'}); err != nil {
		t.Fatal(err)
	}
	for _, tick := range []uint64{100, 611, 612} {
		if err := u.Poll(tick, 24000000, 24000000); err != nil {
			t.Fatal(err)
		}
		if tick < 612 && read(0x40) != 0 {
			t.Fatal("premature receive timeout")
		}
	}
	if read(0x40) != rxTimeoutIRQ || read(0) != 'A' || read(0x40) != 0 {
		t.Fatal("reading data must clear the timeout")
	}
	if len(levels) != 2 || !levels[0] || levels[1] {
		t.Fatalf("interrupt levels = %v", levels)
	}
}
