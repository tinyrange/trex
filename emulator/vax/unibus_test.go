package vax

import (
	"bytes"
	"hash/crc32"
	"testing"

	"github.com/tinyrange/trex/vmm/ethernet"
)

func TestDEUNARingsAndMulticastFilter(t *testing.T) {
	lan := ethernet.NewSwitch()
	peer := lan.Connect()
	u := unibus{ram: make([]byte, 2048), endpoint: lan.Connect(), factory: [6]byte{2, 0, 0, 0, 0, 1}}
	u.reset()
	// The ring buffers cross a UNIBUS page mapped to a different physical page.
	u.maps[0], u.maps[1] = 1<<31, 1<<31|2
	u.csr[0], u.csr[1] = 64, 3
	u.rx = ring{base: 128, stride: 8, length: 2}
	u.tx = ring{base: 144, stride: 8, length: 1}
	d := u.ram[128:136]
	le.PutUint16(d, 128)
	le.PutUint32(d[2:], 500)
	d[5] = 128
	f := make([]byte, 60)
	copy(f, []byte{0xab, 0, 0, 1, 0, 123, 2, 0, 0, 0, 0, 2})
	if err := peer.Send(f); err != nil {
		t.Fatal(err)
	}
	u.receive()
	if d[5] != 128 {
		t.Fatal("unsubscribed multicast consumed a descriptor")
	}

	u.ram[0], u.ram[2], u.ram[5] = 7, 64, 1
	copy(u.ram[64:], f[:6])
	if !u.command() {
		t.Fatal("multicast setup failed")
	}
	if err := peer.Send(f); err != nil {
		t.Fatal(err)
	}
	u.receive()
	if d[5] != 3 || le.Uint16(d[6:]) != 64 || u.rx.index != 1 || !u.irq || u.reg(ubaBase+13*4, false, 0) != 0120 {
		t.Fatalf("receive descriptor %x, index %d, irq %t", d, u.rx.index, u.irq)
	}
	received := make([]byte, 64)
	if !u.dma(500, received, false) || !bytes.Equal(f, received[:60]) || le.Uint32(received[60:]) != crc32.ChecksumIEEE(f) {
		t.Fatalf("received %x", received)
	}
	d = u.ram[144:152]
	le.PutUint16(d, 60)
	le.PutUint32(d[2:], 500)
	d[5] = 0x83
	u.transmit()
	copy(f[6:12], u.mac[:])
	if d[5] != 3 || !bytes.Equal(f, peer.Receive()) {
		t.Fatal("transmitted frame or ownership incorrect")
	}
	if u.dma(1024, received, false) {
		t.Fatal("invalid UNIBUS mapping accepted")
	}
}
