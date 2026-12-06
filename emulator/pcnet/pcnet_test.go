package pcnet

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/vmm/ethernet"
)

type memory []byte

func (m memory) dma(address uint32, data []byte, write bool) error {
	if write {
		copy(m[address:], data)
	} else {
		copy(data, m[address:])
	}
	return nil
}

var le = binary.LittleEndian

func (c *Controller) csrWrite(r, v uint32) { c.Write(0x14, 4, r); c.Write(0x10, 4, v) }
func (c *Controller) csrRead(r uint32) uint32 {
	c.Write(0x14, 4, r)
	return c.Read(0x10, 4)
}

// A 32-bit driver: DWIO, SWSTYLE 2, a two-entry receive ring and a
// one-entry transmit ring.
func TestInitialiseTransmitAndReceive(t *testing.T) {
	sw := ethernet.NewSwitch()
	peer := sw.Connect()
	m := make(memory, 1<<20)
	mac := [6]byte{0x08, 0x00, 0x5a, 1, 2, 3}
	c := New(mac, m.dma, sw.Connect())
	if got := c.Read(0, 4); got != 0x015a0008 {
		t.Fatalf("APROM %#x", got)
	}
	c.Write(0x10, 4, 0) // enter DWIO
	c.Write(0x14, 4, 20)
	c.Write(0x1c, 4, 2) // SWSTYLE 2
	const ib, rdra, tdra = 0x1000, 0x2000, 0x3000
	m[ib+2], m[ib+3] = 1<<4, 0
	copy(m[ib+4:], mac[:])
	le.PutUint32(m[ib+20:], rdra)
	le.PutUint32(m[ib+24:], tdra)
	for i, buf := range []uint32{0x10000, 0x10800} {
		le.PutUint32(m[rdra+16*i:], buf)
		le.PutUint32(m[rdra+16*i+4:], 0x8000_0000|0xf000|uint32(4096-1024))
	}
	c.csrWrite(1, ib&0xffff)
	c.csrWrite(2, ib>>16)
	c.csrWrite(0, csr0Init|csr0Iena)
	if got := c.csrRead(0); got&csr0Idon == 0 || !c.Interrupt() {
		t.Fatalf("CSR0 after init %#x", got)
	}
	c.csrWrite(0, csr0Idon|csr0Strt|csr0Iena)
	if got := c.csrRead(0); got&(csr0Txon|csr0Rxon) != csr0Txon|csr0Rxon || c.Interrupt() {
		t.Fatalf("CSR0 after start %#x", got)
	}
	out := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac[:]...)
	out = append(append(out, 8, 6), bytes.Repeat([]byte{9}, 28)...)
	copy(m[0x20000:], out)
	le.PutUint32(m[tdra:], 0x20000)
	le.PutUint32(m[tdra+4:], 0x8300_0000|uint32(-len(out))&0xfff|0xf000)
	c.csrWrite(0, csr0Tdmd|csr0Iena)
	if sent := peer.Receive(); len(sent) != 60 || !bytes.Equal(sent[:len(out)], out) {
		t.Fatalf("transmitted %x", sent)
	}
	if le.Uint32(m[tdra+4:])&0x8000_0000 != 0 || c.csrRead(0)&csr0Tint == 0 {
		t.Fatal("transmit descriptor not released")
	}
	// A frame larger than one buffer spans both receive entries.
	in := append(append(append(mac[:], 2, 0, 0, 0, 0, 7), 8, 0), bytes.Repeat([]byte{5}, 2000-14)...)
	in = in[:1514]
	if err := peer.Send(in); err != nil {
		t.Fatal(err)
	}
	if err := c.Poll(); err != nil {
		t.Fatal(err)
	}
	first, second := le.Uint32(m[rdra+4:]), le.Uint32(m[rdra+20:])
	if first&0x8000_0000 != 0 || first>>16&stp == 0 || first>>16&enp != 0 {
		t.Fatalf("first RMD1 %#x", first)
	}
	if second&0x8000_0000 != 0 || second>>16&(enp|rxPhysical) != enp|rxPhysical || le.Uint32(m[rdra+24:])&0xfff != 1518 {
		t.Fatalf("last RMD1 %#x, message %d", second, le.Uint32(m[rdra+24:])&0xfff)
	}
	if !bytes.Equal(append(append([]byte{}, m[0x10000:0x10000+1024]...), m[0x10800:0x10800+490]...), in) {
		t.Fatal("received data mismatch")
	}
	if c.csrRead(0)&csr0Rint == 0 || !c.Interrupt() {
		t.Fatal("receive interrupt")
	}
	// Unicast to another station is filtered.
	other := append([]byte{2, 0, 0, 0, 0, 1}, in[6:60]...)
	_ = peer.Send(other)
	_ = c.Poll()
	if c.Received != 1 {
		t.Fatalf("received %d frames", c.Received)
	}
}

// The 16-bit (LANCE) style with word I/O.
func TestSixteenBitStyle(t *testing.T) {
	sw := ethernet.NewSwitch()
	peer := sw.Connect()
	m := make(memory, 1<<20)
	mac := [6]byte{0x08, 0x00, 0x5a, 4, 5, 6}
	c := New(mac, m.dma, sw.Connect())
	const ib, rdra, tdra = 0x1000, 0x2000, 0x3000
	copy(m[ib+2:], mac[:])
	le.PutUint32(m[ib+16:], rdra)
	le.PutUint32(m[ib+20:], tdra)
	le.PutUint16(m[rdra:], 0x4000)
	le.PutUint16(m[rdra+2:], 0x8000)
	le.PutUint16(m[rdra+4:], uint16(-1600&0xffff))
	wr := func(r, v uint32) { c.Write(0x12, 2, r); c.Write(0x10, 2, v) }
	wr(1, ib)
	wr(2, 0)
	wr(0, csr0Init)
	wr(0, csr0Idon|csr0Strt)
	frame := append(mac[:], 2, 0, 0, 0, 0, 7, 8, 6)
	_ = peer.Send(append(frame, bytes.Repeat([]byte{1}, 28)...))
	_ = c.Poll()
	if got := le.Uint16(m[rdra+2:]); got&0x8000 != 0 || got&0x0300 != 0x0300 || le.Uint16(m[rdra+6:]) != 64 {
		t.Fatalf("RMD1 %#x, MCNT %d", got, le.Uint16(m[rdra+6:]))
	}
	if !bytes.Equal(m[0x4000:0x4000+14], frame) {
		t.Fatalf("data %x", m[0x4000:0x4000+14])
	}
}

func TestFastSoftwareResetPreservesBusControl(t *testing.T) {
	sw := ethernet.NewSwitch()
	c := NewFast([6]byte{}, nil, nil, sw.Connect())
	c.Write(0x10, 4, 0) // DWIO
	c.Write(0x14, 4, 20)
	c.Write(0x1c, 4, 3) // SWSTYLE 3
	c.Write(0x14, 4, 33)
	c.Write(0x1c, 4, 1) // MII basic status register
	c.csrWrite(0, csr0Strt)
	c.csrWrite(5, csr5Suspend)
	c.Read(0x18, 4)
	if rap, status := c.Read(0x14, 4), c.Read(0x10, 4); rap != 0 || status != csr0Stop {
		t.Fatalf("after S_RESET RAP=%#x CSR0=%#x", rap, status)
	}
	if style := c.csrRead(58); style != 0x103 {
		t.Fatalf("after S_RESET CSR58=%#x", style)
	}
	if status := c.csrRead(5); status&csr5Suspend != 0 {
		t.Fatalf("after S_RESET CSR5=%#x", status)
	}
	c.Write(0x14, 4, 34)
	if status := c.Read(0x1c, 4); status&0x24 != 0x24 {
		t.Fatalf("after S_RESET MII link or autonegotiation is down: %#x", status)
	}
}

func TestFastUpdatesMulticastFilterWhileSuspended(t *testing.T) {
	c := NewFast([6]byte{}, nil, nil, nil)
	c.Write(0x10, 4, 0)
	c.csrWrite(0, csr0Strt)
	group := [6]byte{0x01, 0x00, 0x5e, 0, 0, 5}
	// 01:00:5e:00:00:05 hashes to bit 55, in CSR11.
	c.csrWrite(11, 0x0080)
	if c.addressMatch(group) != 0 {
		t.Fatal("running controller accepted a write to LADRF")
	}
	c.csrWrite(5, 1)
	c.csrWrite(11, 0x0080)
	c.csrWrite(5, 0)
	if c.addressMatch(group) != rxLogical || c.csrRead(11) != 0x0080 {
		t.Fatal("LADRF write during suspend did not affect receive matching")
	}
	c.csrWrite(5, csr5Suspend)
	c.csrWrite(0, csr0Stop)
	if status := c.csrRead(5); status&csr5Suspend != 0 {
		t.Fatalf("after STOP CSR5=%#x", status)
	}
	c.csrWrite(5, csr5Suspend)
	if status := c.csrRead(5); status&csr5Suspend != 0 {
		t.Fatalf("while stopped CSR5=%#x", status)
	}
}
