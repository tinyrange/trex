package sun386i

import (
	"testing"
	"time"
)

func TestTimekeeperLatchedReadAndWrite(t *testing.T) {
	c := timekeeper{epoch: time.Date(1991, 12, 31, 23, 59, 58, 0, time.UTC)}
	c.write(0, 0, 0x40)
	c.sync(3 * cyclesPerSecond)
	if c.registers[1] != 0x58 || c.registers[7] != 0x91 {
		t.Fatal(c.registers)
	}
	c.write(3*cyclesPerSecond, 0, 0)
	c.sync(3 * cyclesPerSecond)
	if c.registers[1] != 1 || c.registers[7] != 0x92 || c.registers[6] != 1 {
		t.Fatal(c.registers)
	}
	c.write(3*cyclesPerSecond, 0, 0x80)
	c.write(3*cyclesPerSecond, 1, 0x93)
	c.write(3*cyclesPerSecond, 0, 0)
	c.sync(20 * cyclesPerSecond)
	if c.registers[1] != 0x93 {
		t.Fatal("stopped oscillator advanced")
	}
}
