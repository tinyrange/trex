package usb

import (
	"bytes"
	"testing"
)

func TestUSBHIDStallRecoveryAndBounds(t *testing.T) {
	d := NewHID(false)
	if d.setup([]byte{0x80, 6, 0, 0xff, 0, 0, 8, 0}) {
		t.Fatal("unknown descriptor did not stall")
	}
	if !d.setup([]byte{0x80, 6, 0, 1, 0, 0, 8, 0}) || len(d.reply) != 8 {
		t.Fatal("new SETUP did not clear stall/limit length")
	}
	if d.setup([]byte{0, 5, 128, 0, 0, 0, 0, 0}) {
		t.Fatal("out-of-range address accepted")
	}
	d.configuration = 1
	for n := 0; n < 1024; n++ {
		if err := d.Key("a", n%2 == 0); err != nil {
			t.Fatal(err)
		}
	}
	before := append([]byte(nil), d.report...)
	if err := d.Key("b", true); err == nil || !bytes.Equal(before, d.report) {
		t.Fatal("queue overflow changed live key state")
	}
}
