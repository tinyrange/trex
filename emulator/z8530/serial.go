// Package z8530 models the two-channel serial controller used by Sun workstations.
package z8530

import (
	"fmt"
	"io"
)

// The Z8530 has a pair of byte ports per channel. Channel B occupies the
// lower four bytes and channel A is wired to the workstation console.

type serialChannel struct {
	pointer   byte
	wr        [16]byte
	txPending bool
	rx        []byte // received characters not yet read from RR8
}

// receiveLimit bounds the characters an operator can queue ahead of the guest.
const receiveLimit = 4096

type Port struct {
	channel        [2]serialChannel
	master, vector byte
}

func (s *Port) pending() byte {
	var irq byte
	for i := range s.channel {
		ch := &s.channel[i]
		if ch.txPending && ch.wr[1]&2 != 0 {
			irq |= 2 << (3 * i)
		}
		// WR1 bits 3-4 select a receive interrupt mode; WR3 bit 0 enables the receiver.
		if len(ch.rx) != 0 && ch.wr[1]&0x18 != 0 && ch.wr[3]&1 != 0 {
			irq |= 4 << (3 * i)
		}
	}
	return irq
}

func (s *Port) Access(offset uint64, value []byte, write bool, output io.Writer) error {
	if offset >= 8 || offset%2 != 0 || len(value) != 1 {
		return fmt.Errorf("z8530: invalid register offset %#x or width %d", offset, len(value))
	}
	i := offset >> 2
	ch := &s.channel[i]
	r := ch.pointer
	ch.pointer = 0
	if offset&2 != 0 {
		r = 8
	}
	if !write {
		switch r {
		case 0:
			value[0] = 0x2c // CTS, DCD, empty transmitter
			if len(ch.rx) != 0 {
				value[0] |= 1 // receive character available
			}
		case 1:
			value[0] = 1 // all sent
		case 2:
			value[0] = s.vector
			if i == 0 {
				value[0] = s.statusVector()
			}
		case 3:
			value[0] = 0
			if i == 1 {
				value[0] = s.pending()
			}
		case 8:
			value[0] = 0
			if len(ch.rx) != 0 {
				value[0] = ch.rx[0]
				ch.rx = ch.rx[1:]
			}
		case 10:
			value[0] = 0 // no sync status
		case 12, 13, 15:
			value[0] = ch.wr[r]
		default:
			return fmt.Errorf("z8530: unsupported read register %d", r)
		}
		return nil
	}
	v := value[0]
	switch r {
	case 0:
		ch.pointer = v & 7
		if v>>3&7 == 1 {
			ch.pointer |= 8
		} // point high
		if v&0x38 == 0x28 {
			ch.txPending = false
		}
	case 2:
		s.vector = v
	case 8:
		if ch.wr[5]&8 != 0 {
			if i == 1 && output != nil {
				if _, err := output.Write(value); err != nil {
					return err
				}
			}
			ch.txPending = true
		}
	case 9:
		switch v >> 6 {
		case 1:
			s.channel[0] = serialChannel{}
		case 2:
			s.channel[1] = serialChannel{}
		case 3:
			*s = Port{}
		}
		s.master = v & 0x3f
	default:
		ch.wr[r] = v
	}
	return nil
}

// InitializeConsole configures channel A for the monitor's 9600-baud console.
func (s *Port) InitializeConsole() {
	s.channel[1].wr = [16]byte{3: 0xc1, 4: 0x44, 5: 0xea, 11: 0x50, 12: 14, 14: 3}
}

// Receive queues characters typed on the console, channel A.
func (s *Port) Receive(data []byte) {
	ch := &s.channel[1]
	room := receiveLimit - len(ch.rx)
	if room <= 0 {
		return
	}
	ch.rx = append(ch.rx, data[:min(len(data), room)]...)
}

func (s *Port) Interrupt() bool { return s.master&8 != 0 && s.pending() != 0 }

func (s *Port) Registers() (a, other [16]byte, master, pending byte) {
	return s.channel[1].wr, s.channel[0].wr, s.master, s.pending()
}

func (s *Port) statusVector() byte {
	// Highest priority first: A receive, A transmit, B receive, B transmit.
	status := byte(3) // no pending interrupt
	switch pending := s.pending(); {
	case pending&0x20 != 0:
		status = 6
	case pending&0x10 != 0:
		status = 4
	case pending&0x04 != 0:
		status = 2
	case pending&0x02 != 0:
		status = 0
	}
	if s.master&0x10 == 0 {
		return s.vector&^0x0e | status<<1
	}
	return s.vector&^0x70 | (status&1)<<6 | (status&2)<<4 | (status&4)<<2
}

// InterruptVector is the byte driven by the SCC on interrupt acknowledge.
func (s *Port) InterruptVector() (byte, bool) {
	if !s.Interrupt() || s.master&2 != 0 {
		return 0, false
	}
	if s.master&1 != 0 {
		return s.statusVector(), true
	}
	return s.vector, true
}
