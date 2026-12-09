package power

import (
	"math/bits"
	"testing"
)

func TestBurgundyFrameCountTracksSampleClock(t *testing.T) {
	var sound burgundy
	read := func(now uint64, want uint32) {
		t.Helper()
		value, ok := sound.access(now, 0x50, false, 0)
		if got := bits.ReverseBytes32(uint32(value)); !ok || got != want {
			t.Fatalf("frame count at %d µs is %d, want %d", now, got, want)
		}
	}
	read(10000, 441)
	sound.access(10000, 0, true, uint64(bits.ReverseBytes32(0x200)))
	read(10000, 441)
	read(20000, 441+220)
	sound.access(20000, 0x50, true, uint64(bits.ReverseBytes32(0xfffffffe)))
	read(20000, 0xfffffffe)
	read(20100, 0)
}
