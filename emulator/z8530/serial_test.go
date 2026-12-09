package z8530

import "testing"

func access(t *testing.T, s *Port, offset uint64, reg byte, value byte, write bool) byte {
	t.Helper()
	if reg != 0 {
		if err := s.Access(offset, []byte{reg}, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	b := []byte{value}
	if err := s.Access(offset, b, write, nil); err != nil {
		t.Fatal(err)
	}
	return b[0]
}

// Channel A's control port is at offset 4 and its data port at offset 6.
func TestConsoleReceive(t *testing.T) {
	var s Port
	if access(t, &s, 4, 0, 0, false)&1 != 0 {
		t.Fatal("empty receiver reports a character")
	}
	s.Receive([]byte("ok"))
	if access(t, &s, 4, 0, 0, false)&1 == 0 {
		t.Fatal("RR0 does not report the received character")
	}
	if s.Interrupt() {
		t.Fatal("receive interrupt raised before it was enabled")
	}
	access(t, &s, 4, 1, 0x10, true) // WR1: interrupt on all received characters
	access(t, &s, 4, 3, 0xc1, true) // WR3: enable the receiver
	access(t, &s, 4, 9, 0x09, true) // WR9: master interrupt enable, vector includes status
	if !s.Interrupt() {
		t.Fatal("no receive interrupt")
	}
	if got := access(t, &s, 4, 3, 0, false); got != 0x20 {
		t.Fatalf("RR3 = %#x, want channel A receive pending", got)
	}
	if v, ok := s.InterruptVector(); !ok || v>>1&7 != 6 {
		t.Fatalf("vector %#x, %v: want channel A receive status", v, ok)
	}
	for _, want := range []byte("ok") {
		if got := access(t, &s, 6, 0, 0, false); got != want {
			t.Fatalf("RR8 = %q, want %q", got, want)
		}
	}
	if s.Interrupt() || access(t, &s, 4, 0, 0, false)&1 != 0 {
		t.Fatal("receiver still reports data after the queue drained")
	}
}

func TestReceiveIsBounded(t *testing.T) {
	var s Port
	s.Receive(make([]byte, receiveLimit+10))
	s.Receive([]byte("x"))
	if len(s.channel[1].rx) != receiveLimit {
		t.Fatalf("queued %d characters, want %d", len(s.channel[1].rx), receiveLimit)
	}
}

func TestDisconnectedSDLCSignalsAbortAndTransmitUnderrun(t *testing.T) {
	var s Port
	s.SetDisconnected()
	access(t, &s, 0, 4, 0x20, true)
	access(t, &s, 0, 3, 0xdd, true)
	access(t, &s, 0, 15, 0x80, true)
	access(t, &s, 0, 1, 1, true)
	access(t, &s, 0, 9, 0x0a, true)
	for range 6 {
		s.ClockDisconnectedSDLC()
	}
	if s.Interrupt() {
		t.Fatal("an idle mark shorter than seven bits triggered an abort")
	}
	s.ClockDisconnectedSDLC()
	if !s.Interrupt() || access(t, &s, 0, 0, 0, false)&0x90 != 0x90 {
		t.Fatal("seven marks did not set the abort and hunt flags and interrupt")
	}
	access(t, &s, 0, 0, 0x10, true)
	access(t, &s, 0, 0, 0xc0, true)
	if s.Interrupt() || access(t, &s, 0, 0, 0, false)&0x40 != 0 {
		t.Fatal("WR0 did not reset the interrupt and underrun latches")
	}
	s.ClockDisconnectedSDLC()
	if access(t, &s, 0, 0, 0, false)&0x40 == 0 {
		t.Fatal("empty serial transmitter did not report an underrun")
	}
}
