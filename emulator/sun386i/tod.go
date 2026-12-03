package sun386i

import "time"

// M48T02 timekeeper, at the end of the battery-backed SRAM page. The
// calendar advances on the board clock and the guest can latch or reset it.
const todBase = 0xfd0007f8

type timekeeper struct {
	epoch         time.Time
	start         uint64
	stopped       bool
	weekdayOffset int
	registers     [8]byte
}

func bcd(n int) byte     { return byte(n/10<<4 | n%10) }
func decimal(v byte) int { return int(v>>4)*10 + int(v&15) }

func (t *timekeeper) sync(cycles uint64) {
	if t.registers[0]&0xc0 != 0 || t.stopped {
		return
	}
	elapsed := (cycles - t.start) / cyclesPerSecond
	now := t.epoch.Add(time.Duration(elapsed) * time.Second)
	r := &t.registers
	r[1], r[2], r[3] = bcd(now.Second()), bcd(now.Minute()), bcd(now.Hour())
	r[4] = r[4]&0x40 | byte(1+(int(now.Weekday())+t.weekdayOffset)%7)
	r[5], r[6], r[7] = bcd(now.Day()), bcd(int(now.Month())), bcd(now.Year()%100)
}

func (t *timekeeper) write(cycles uint64, reg int, v byte) {
	if reg != 0 {
		if t.registers[0]&0x80 != 0 {
			t.registers[reg] = v
		}
		return
	}
	t.sync(cycles)
	r := &t.registers
	if r[0]&0x80 != 0 && v&0x80 == 0 {
		year := 1900 + decimal(r[7])
		t.epoch = time.Date(year, time.Month(decimal(r[6]&31)), decimal(r[5]&63), decimal(r[3]&63), decimal(r[2]&127), decimal(r[1]&127), 0, time.UTC)
		t.start = cycles
		t.stopped = r[1]&0x80 != 0
		t.weekdayOffset = (int(r[4]&7) - 1 - int(t.epoch.Weekday()) + 14) % 7
	}
	r[0] = v
}
