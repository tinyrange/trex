package adb

import "testing"

func TestTalkKeyboardRegisterThreeOnWire(t *testing.T) {
	var bus Bus
	bus.Reset()
	advance := func(high bool, ticks int) {
		for range ticks {
			bus.Tick(high)
		}
	}
	pulse := func(low int) {
		advance(false, low)
		advance(true, bitClocks-low)
	}
	advance(false, 365) // Attention
	advance(true, 31)   // Sync
	for mask := 0x80; mask != 0; mask >>= 1 {
		if 0x2f&mask != 0 {
			pulse(oneLowClocks)
		} else {
			pulse(zeroLowClocks)
		}
	}
	advance(false, stopLowClocks)
	advance(true, turnaroundClocks)
	count := 0
	word := uint16(0)
	for bit := 0; bit < 18; bit++ {
		count = 0
		for range bitClocks {
			if !bus.Tick(true) {
				count++
			}
		}
		if bit > 0 && bit <= 16 {
			word <<= 1
			if count == oneLowClocks {
				word |= 1
			} else if count != zeroLowClocks {
				t.Fatalf("unexpected bit %d low duration %d", bit, count)
			}
		}
	}
	if word != 0x6201 {
		t.Fatalf("keyboard register 3 = %#04x, want %#04x", word, 0x6201)
	}
}
