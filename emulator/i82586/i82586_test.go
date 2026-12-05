package i82586

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/vmm/ethernet"
)

// memory is a 16 MiB 24-bit system bus.
type memory []byte

func (m memory) dma(address uint32, data []byte, write bool) error {
	if write {
		copy(m[address:], data)
	} else {
		copy(data, m[address:])
	}
	return nil
}

func (m memory) put16(a uint32, v uint16) { binary.LittleEndian.PutUint16(m[a:], v) }
func (m memory) put24(a uint32, v uint32) { binary.LittleEndian.PutUint32(m[a:], v&0xffffff) }
func (m memory) get16(a uint32) uint16    { return binary.LittleEndian.Uint16(m[a:]) }

// Layout, as a driver would build it: SCP at the top of the bus, ISCP and
// SCB at base 0x100000, command block, transmit buffer, RFDs and RBDs.
const (
	base = 0x100000
	iscp = 0x100000
	scb  = 0x10 // offsets from base
	cb   = 0x40
	tbd  = 0x80
	rfd0 = 0x100
	rfd1 = 0x140
	rbd0 = 0x200
	rbd1 = 0x210
	buf0 = 0x200000
	buf1 = 0x200800
	txb  = 0x300000
)

func TestInitialiseTransmitAndReceive(t *testing.T) {
	sw := ethernet.NewSwitch()
	peer := sw.Connect()
	m := make(memory, 16<<20)
	c := New(m.dma, sw.Connect())
	m.put24(SCPAddress+6, iscp)
	m[iscp] = 1
	m.put16(iscp+2, scb)
	m.put24(iscp+4, base)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	if m[iscp] != 0 || m.get16(base+scb)&(statusCX|statusCNA) != statusCX|statusCNA || !c.Interrupt() {
		t.Fatalf("initialisation: busy %d status %#x", m[iscp], m.get16(base+scb))
	}
	// Acknowledge, then run IA setup followed by a transmit, and start the RU.
	mac := []byte{8, 0, 0x20, 1, 2, 3}
	m.put16(base+cb+2, 1)
	m.put16(base+cb+4, cb+0x20)
	copy(m[base+cb+6:], mac)
	tx := uint32(cb + 0x20)
	m.put16(base+tx+2, 4|cbEL|cbInt)
	m.put16(base+tx+4, null)
	m.put16(base+tx+6, tbd)
	copy(m[base+tx+8:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x08, 0x06})
	m.put16(base+tbd, 46|rbdEOF)
	m.put16(base+tbd+2, null)
	m.put24(base+tbd+4, txb)
	copy(m[txb:], bytes.Repeat([]byte{0x5a}, 46))
	// Two RFDs; only the first names its buffers.
	for _, r := range []struct{ rfd, link, rbd uint16 }{{rfd0, rfd1, rbd0}, {rfd1, null, null}} {
		m.put16(base+uint32(r.rfd)+2, 0)
		m.put16(base+uint32(r.rfd)+4, r.link)
		m.put16(base+uint32(r.rfd)+6, r.rbd)
	}
	m.put16(base+rfd1+2, cbEL)
	m.put16(base+rbd0+2, rbd1)
	m.put24(base+rbd0+4, buf0)
	m.put16(base+rbd0+8, 1600)
	m.put16(base+rbd1+2, null)
	m.put24(base+rbd1+4, buf1)
	m.put16(base+rbd1+8, 1600|rbdEL)
	m.put16(base+scb+2, statusCX|statusCNA|1<<8|1<<4) // ack, CU start, RU start
	m.put16(base+scb+4, cb)
	m.put16(base+scb+6, rfd0)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	if m.get16(base+cb)&(cbComplete|cbOK) != cbComplete|cbOK || m.get16(base+tx)&(cbComplete|cbOK) != cbComplete|cbOK {
		t.Fatalf("command status %#x %#x", m.get16(base+cb), m.get16(base+tx))
	}
	if s := m.get16(base + scb); s&0x700 != cuIdle || s&0x70 != ruReady || s&statusCX == 0 {
		t.Fatalf("SCB status %#x", s)
	}
	sent := peer.Receive()
	if len(sent) != 60 || !bytes.Equal(sent[6:12], mac) || sent[12] != 8 || sent[13] != 6 || sent[14] != 0x5a {
		t.Fatalf("transmitted %x", sent)
	}
	// Two frames from the peer: the second continues in the next buffer.
	for i, payload := range [][]byte{bytes.Repeat([]byte{1}, 50), bytes.Repeat([]byte{2}, 60)} {
		frame := append(append(append([]byte{}, mac...), 2, 0, 0, 0, 0, 9, 8, 0), payload...)
		if err := peer.Send(frame); err != nil {
			t.Fatal(err)
		}
		if err := c.Poll(); err != nil {
			t.Fatal(err)
		}
		rfd, buffer, rbd := uint32(rfd0), uint32(buf0), uint32(rbd0)
		if i == 1 {
			rfd, buffer, rbd = rfd1, buf1, rbd1
		}
		if m.get16(base+rfd)&(cbComplete|cbOK) != cbComplete|cbOK || !bytes.Equal(m[base+rfd+14:base+rfd+20], []byte{2, 0, 0, 0, 0, 9}) {
			t.Fatalf("frame %d RFD %#x", i, m.get16(base+rfd))
		}
		if got := m.get16(base + rbd); got != uint16(len(payload))|rbdEOF|rbdFilled || !bytes.Equal(m[buffer:buffer+uint32(len(payload))], payload) {
			t.Fatalf("frame %d RBD count %#x", i, got)
		}
	}
	if s := m.get16(base + scb); s&statusFR == 0 || s&0x70 != ruNoRes || s&statusRNR == 0 {
		t.Fatalf("after the last RFD: status %#x", s)
	}
	// Acknowledging every event drops the interrupt.
	m.put16(base+scb+2, 0xf000)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	if c.Interrupt() {
		t.Fatal("interrupt held after acknowledgement")
	}
}

// SunOS configures AL-LOC, so a received frame arrives whole in the buffers;
// a short frame from the switch is padded to the 60-byte wire minimum.
func TestReceiveHeaderInBuffer(t *testing.T) {
	sw := ethernet.NewSwitch()
	peer := sw.Connect()
	m := make(memory, 16<<20)
	c := New(m.dma, sw.Connect())
	m.put24(SCPAddress+6, iscp)
	m[iscp] = 1
	m.put16(iscp+2, scb)
	m.put24(iscp+4, base)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	mac := []byte{8, 0, 0x20, 1, 2, 3}
	m.put16(base+cb+2, 1)
	m.put16(base+cb+4, cb+0x20)
	copy(m[base+cb+6:], mac)
	m.put16(base+cb+0x20+2, 2|cbEL)
	m.put16(base+cb+0x20+4, null)
	copy(m[base+cb+0x20+6:], []byte{0x0c, 0x0d, 0x00, 0x2e, 0x00, 0x60, 0x00, 0xf2, 0x00, 0x03, 0x40, 0x00})
	m.put16(base+rfd0+2, cbEL)
	m.put16(base+rfd0+4, null)
	m.put16(base+rfd0+6, rbd0)
	m.put16(base+rbd0+2, null)
	m.put24(base+rbd0+4, buf0)
	m.put16(base+rbd0+8, 1600|rbdEL)
	m.put16(base+scb+2, statusCX|statusCNA|1<<8|1<<4)
	m.put16(base+scb+4, cb)
	m.put16(base+scb+6, rfd0)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	// The transmit buffer holds the whole frame; nothing is prepended.
	out := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac...)
	out = append(append(out, 8, 6), bytes.Repeat([]byte{3}, 46)...)
	m.put16(base+cb+2, 4|cbEL)
	m.put16(base+cb+4, null)
	m.put16(base+cb+6, tbd)
	m.put16(base+tbd, uint16(len(out))|rbdEOF)
	m.put16(base+tbd+2, null)
	m.put24(base+tbd+4, txb)
	copy(m[txb:], out)
	m.put16(base+scb+2, statusCX|statusCNA|1<<8)
	if err := c.Attention(); err != nil {
		t.Fatal(err)
	}
	if sent := peer.Receive(); !bytes.Equal(sent, out) {
		t.Fatalf("transmitted %x", sent)
	}
	arp := append(append(append([]byte{}, mac...), 2, 0, 0, 0, 0, 9, 8, 6), bytes.Repeat([]byte{7}, 28)...)
	if err := peer.Send(arp); err != nil {
		t.Fatal(err)
	}
	if err := c.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := m.get16(base + rfd0); got&(cbComplete|cbOK) != cbComplete|cbOK {
		t.Fatalf("RFD status %#x", got)
	}
	if got := m.get16(base + rbd0); got != 60|rbdEOF|rbdFilled || !bytes.Equal(m[buf0:buf0+42], arp) || m[buf0+42] != 0 {
		t.Fatalf("RBD count %#x, buffer %x", got, m[buf0:buf0+60])
	}
}
