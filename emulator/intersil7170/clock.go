package intersil7170

import "time"

// The Intersil 7170 stores binary calendar fields and latches periodic events
// until software reads its interrupt register. Board time advances from CPU
// instruction boundaries, independently of the host's wall clock.
type Clock struct {
	fields                [16]byte
	command, mask, events byte
	ticks                 uint32
}

func (c *Clock) Access(offset uint64, p *byte, write bool) {
	switch offset {
	case 16:
		if write {
			c.mask = *p & 0x7f
		} else {
			*p = c.events
			if c.events&c.mask != 0 {
				*p |= 0x80
			}
			c.events = 0
		}
	case 17:
		if write {
			c.command = *p
		} else {
			*p = c.command
		}
	default:
		if write {
			c.fields[offset] = *p
		} else {
			*p = c.fields[offset]
		}
	}
}

func (c *Clock) Advance() {
	if c.command&8 == 0 {
		return
	}
	c.ticks++
	if c.ticks < 10000 {
		return
	}
	c.ticks = 0
	f := &c.fields
	c.events |= 2
	f[0]++
	if f[0]%10 == 0 {
		c.events |= 4
	}
	if f[0] < 100 {
		return
	}
	f[0] = 0
	c.events |= 8
	f[3]++
	if f[3] < 60 {
		return
	}
	f[3] = 0
	c.events |= 0x10
	f[2]++
	if f[2] < 60 {
		return
	}
	f[2] = 0
	c.events |= 0x20
	f[1]++
	if f[1] < 24 {
		return
	}
	f[1] = 0
	c.events |= 0x40
	next := time.Date(1968+int(f[6]), time.Month(f[4]), int(f[5])+1, 0, 0, 0, 0, time.UTC)
	f[4], f[5], f[6], f[7] = byte(next.Month()), byte(next.Day()), byte((next.Year()-1968)%100), (f[7]+1)%7
}

func New() Clock {
	return Clock{fields: [16]byte{4: 1, 5: 1, 6: 23, 7: 2}, command: 0x0c} // 1991-01-01
}
func (c *Clock) Interrupt() bool { return c.command&0x10 != 0 && c.mask&c.events != 0 }
