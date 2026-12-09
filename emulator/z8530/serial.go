// Package z8530 models the two-channel serial controller used by Sun workstations.
package z8530

import (
	"fmt"
	"io"
	"slices"
)

// The Z8530 has a pair of byte ports per channel. Channel B occupies the
// lower four bytes and channel A is wired to the workstation console.

type serialChannel struct {
	pointer    byte
	wr         [16]byte
	txPending  bool
	rx         []byte // received characters not yet read from RR8
	status     byte
	extPending bool
	markBits   byte
	txBits     byte
	txEOMReset bool
}

// receiveLimit bounds the characters an operator can queue ahead of the guest.
const receiveLimit = 4096

type Port struct {
	channel        [2]serialChannel
	master, vector byte
	disconnected   bool
	recent         [48]RegisterAccess
	accesses       uint64
}

// SetDisconnected selects deasserted CTS and DCD inputs for both channels.
func (s *Port) SetDisconnected() { s.disconnected = true }

// SetConnected asserts CTS and DCD for the attached console.
func (s *Port) SetConnected() { s.disconnected = false }

// Clone returns independent register and receive state.
func (s *Port) Clone() Port {
	copyPort := *s
	for i := range copyPort.channel {
		copyPort.channel[i].rx = slices.Clone(s.channel[i].rx)
	}
	return copyPort
}

type RegisterAccess struct {
	Channel, Register, Value byte
	Write                    bool
}

func (s *Port) RecentRegisters() []RegisterAccess {
	count := min(s.accesses, uint64(len(s.recent)))
	result := make([]RegisterAccess, count)
	for i := range result {
		result[i] = s.recent[(s.accesses-count+uint64(i))%uint64(len(s.recent))]
	}
	return result
}

func (s *Port) remember(channel, register, value byte, write bool) {
	s.recent[s.accesses%uint64(len(s.recent))] = RegisterAccess{channel, register, value, write}
	s.accesses++
}

func (s *Port) pending() byte {
	var irq byte
	for i := range s.channel {
		ch := &s.channel[i]
		if ch.extPending && ch.wr[1]&1 != 0 {
			irq |= 1 << (3 * i)
		}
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
			if s.disconnected {
				value[0] = 0x04 | ch.status
				if !ch.txEOMReset {
					value[0] |= 0x40
				}
				if ch.txBits != 0 {
					value[0] &^= 4
				}
			}
			if len(ch.rx) != 0 {
				value[0] |= 1 // receive character available
			}
		case 1:
			value[0] = 1 // all sent
			if s.disconnected && ch.txBits != 0 {
				value[0] = 0
			}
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
		s.remember(byte(i), r, value[0], false)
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
		if v&0x38 == 0x10 { // Reset External/Status interrupts.
			ch.extPending = false
		}
		if s.disconnected && v&0xc0 == 0xc0 { // Reset Tx underrun/EOM latch.
			ch.txEOMReset = true
		}
	case 2:
		s.vector = v
	case 8:
		if i != 1 {
			output = nil
		}
		if err := s.transmit(ch, value, output); err != nil {
			return err
		}
	case 9:
		switch v >> 6 {
		case 1:
			s.channel[0] = serialChannel{}
		case 2:
			s.channel[1] = serialChannel{}
		case 3:
			s.channel, s.master, s.vector = [2]serialChannel{}, 0, 0
		}
		s.master = v & 0x3f
	default:
		ch.wr[r] = v
		if s.disconnected && r == 3 && v&0x10 != 0 {
			ch.status |= 0x10 // Enter Hunt.
		}
	}
	s.remember(byte(i), r, v, true)
	return nil
}

func (s *Port) transmit(ch *serialChannel, data []byte, output io.Writer) error {
	if ch.wr[5]&8 == 0 {
		return nil
	}
	if output != nil {
		if _, err := output.Write(data); err != nil {
			return err
		}
	}
	if s.disconnected && ch.wr[4]&0x3c == 0x20 {
		ch.txBits = 8
		ch.txPending = false
	} else {
		ch.txPending = true
	}
	return nil
}

// ClockDisconnectedSDLC advances the channel by one bit period on a
// disconnected line. Idle NRZI is an uninterrupted mark and therefore an
// SDLC abort once the receiver observes seven consecutive ones.
func (s *Port) ClockDisconnectedSDLC() {
	if !s.disconnected {
		return
	}
	for i := range s.channel {
		ch := &s.channel[i]
		if ch.wr[4]&0x3c == 0x20 {
			if ch.txBits != 0 {
				ch.txBits--
				if ch.txBits == 0 {
					ch.txPending = true
				}
			} else if ch.txEOMReset {
				ch.txEOMReset = false
				if ch.wr[15]&0x40 != 0 {
					ch.extPending = true
				}
			}
		}
		if ch.wr[3]&1 == 0 || ch.wr[4]&0x3c != 0x20 {
			ch.markBits = 0
			ch.status &^= 0x80
			continue
		}
		if ch.markBits == 7 {
			continue
		}
		ch.markBits++
		if ch.markBits == 7 {
			ch.status |= 0x90
			if ch.wr[15]&0x80 != 0 {
				ch.extPending = true
			}
		}
	}
}

// InitializeConsole configures channel A for the monitor's 9600-baud console.
func (s *Port) InitializeConsole() {
	s.channel[1].wr = [16]byte{3: 0xc1, 4: 0x44, 5: 0xea, 11: 0x50, 12: 14, 14: 3}
}

// Receive queues characters typed on the console, channel A.
func (s *Port) Receive(data []byte) {
	ch := &s.channel[1]
	room := s.ReceiveCapacity()
	if room <= 0 {
		return
	}
	ch.rx = append(ch.rx, data[:min(len(data), room)]...)
}

// ReceiveCapacity reports how many more bytes channel A can accept.
func (s *Port) ReceiveCapacity() int { return receiveLimit - len(s.channel[1].rx) }

// ReceiveDMA transfers pending channel A data while the receiver's request
// pin is enabled. An empty receive FIFO produces no DMA request.
func (s *Port) ReceiveDMA(data []byte) int {
	ch := &s.channel[1]
	if ch.wr[1]&0xe0 != 0xe0 || ch.wr[3]&1 == 0 {
		return 0
	}
	n := copy(data, ch.rx)
	ch.rx = ch.rx[n:]
	return n
}

// TransmitDMA accepts one channel A character when the request pin is
// configured for transmit and the data register can accept a byte.
func (s *Port) TransmitDMA(data []byte, output io.Writer) (int, error) {
	ch := &s.channel[1]
	// DTR/REQ also supplies transmit requests, leaving W/REQ available
	// for simultaneous receive DMA.
	requestEnabled := ch.wr[1]&0xe0 == 0xc0 || ch.wr[14]&4 != 0
	if len(data) == 0 || !requestEnabled || ch.wr[5]&8 == 0 || ch.txBits != 0 {
		return 0, nil
	}
	if err := s.transmit(ch, data[:1], output); err != nil {
		return 0, err
	}
	return 1, nil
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
	case pending&0x08 != 0:
		status = 5
	case pending&0x04 != 0:
		status = 2
	case pending&0x02 != 0:
		status = 0
	case pending&0x01 != 0:
		status = 1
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
