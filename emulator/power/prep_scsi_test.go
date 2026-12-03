package power

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/scsi"
)

func TestPRePScriptsOpticalReadInterrupt(t *testing.T) {
	m := NewMachine(Config{Memory: 0x10000, PVR: 0x10100})
	data := rpaTestOptical(bytes.Repeat([]byte{0x4d}, 2048))
	cd, err := scsi.NewOptical(data)
	if err != nil {
		t.Fatal(err)
	}
	n := &prepBoard{pciSCSI: newPRePPCI(true), scsi: prepSCSI{cd: &cd}}
	m.prep = n
	n.pic[0], n.pic[1] = prepPIC{mask: 0xfb, lowest: 7}, prepPIC{base: 8, mask: 0xdf, levelMask: 0x20, lowest: 7}
	const start = 0x80001000
	words := []uint32{
		0x41020000, 0, // select target 2 with ATN
		0x0e000001, 0x80002000, // identify
		0x0a00000a, 0x80002010, // READ(10)
		0x09000800, 0x80003000,
		0x0b000001, 0x80002020, // status
		0x0f000001, 0x80002021, // command complete
		0x48000000, 0, // disconnect
		0x98080000, 0x4a,
	}
	for i, w := range words {
		binary.LittleEndian.PutUint32(m.Mem[0x1000+i*4:], w)
	}
	m.Mem[0x2000], m.Mem[0x2010], m.Mem[0x2018] = 0x80, 0x28, 1
	m.Mem[0x2020], m.Mem[0x2021] = 0xff, 0xff
	n.scsi.reg[0x39] = 4
	// Drive DSP through the upper alias using a big-endian CPU store.
	n.access(m, 0x800010ac, true, 0x00100080, 4)
	if !bytes.Equal(m.Mem[0x3000:0x3800], data) || m.Mem[0x2020] != 0 || m.Mem[0x2021] != 0 {
		t.Fatal("optical transfer", n.scsi.reg)
	}
	if !m.CPUs[0].external || n.scsi.word(0x30) != 0x4a {
		t.Fatal("SCRIPTS interrupt", n.scsi.reg)
	}
	if got, _ := n.access(m, 0xbffffff0, false, 0, 1); got != 13 {
		t.Fatalf("IACK %d", got)
	}
	dstat, _ := n.access(m, 0x8000108c, false, 0, 1)
	if dstat != 0x84 {
		t.Fatalf("DSTAT %x", dstat)
	}
	for _, addr := range []uint64{0x800000a0, 0x80000020} {
		n.access(m, addr, true, 0x20, 1)
	}
	if m.CPUs[0].external {
		t.Fatal("IRQ held after DSTAT and both EOIs")
	}
}

func TestPRePTypeZeroConfiguration(t *testing.T) {
	m := NewMachine(Config{Memory: 0x10000, PVR: 0x10100})
	n := &prepBoard{pciSCSI: newPRePPCI(true)}
	for _, test := range []struct {
		address uint64
		want    uint64
	}{{0x80801000, 0x00100100}, {0x80801100, 0xffffffff}, {0x80c00000, 0xffffffff}} {
		got, ok := n.access(m, test.address, false, 0, 4)
		if !ok || got != test.want {
			t.Fatalf("config at %#x: %#x, handled %t", test.address, got, ok)
		}
	}
}
