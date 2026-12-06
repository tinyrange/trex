package power

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/vmm/ethernet"
)

func TestBCM5605CMIC(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetCisco2621XMMainboard(); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallCisco2600EthernetModule("nm-16esw"); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const pci = 0x68004000
	const bar = 0x40800000
	read := func(address uint64) uint32 {
		t.Helper()
		value, ok := c.Load(address, 4)
		if !ok {
			t.Fatalf("read %#x failed", address)
		}
		return uint32(value)
	}
	write := func(address uint64, data uint32) {
		t.Helper()
		if !c.Store(address, 4, uint64(data)) {
			t.Fatalf("write %#x failed", address)
		}
	}
	if got := read(pci); got != 0x560514e4 {
		t.Fatalf("EtherSwitch PCI identity = %#x", got)
	}
	write(pci+0x10, bar)
	write(pci+4, 6)
	write(bar+0x158, 4<<24|7<<16|0x41)
	write(bar+0x50, 0x91)
	write(bar+0x158, 4<<24|7<<16)
	write(bar+0x50, 0x90)
	if status, data := read(bar+0x50), read(bar+0x15c); status&bcm5605MIIMDone == 0 || data != 0x41 {
		t.Fatalf("MIIM round trip returned %#x status and %#x data", status, data)
	}
	write(bar+0x800, 9<<26|5<<14|8<<7)
	write(bar+0x804, 0x01234567)
	write(bar+0x808, 42)
	write(bar+0x80c, 84)
	write(bar+0x50, 0x80)
	write(bar+0x800, 7<<26|5<<14)
	write(bar+0x804, 0x01234567)
	write(bar+0x50, 0x80)
	if status, header := read(bar+0x50), read(bar+0x800); status&2 == 0 || header>>26 != 8 {
		t.Fatalf("S-Channel read status %#x, header %#x", status, header)
	}
	if first, second := read(bar+0x804), read(bar+0x808); first != 42 || second != 84 {
		t.Fatalf("S-Channel returned %#x, %#x", first, second)
	}
	write(bar+0x800, 9<<26|5<<14|4<<7)
	write(bar+0x804, 0x12200000)
	write(bar+0x808, 0x5aa55aa5)
	write(bar+0x50, 0x80)
	write(bar+0x800, 7<<26|5<<14)
	write(bar+0x804, 0x12000000)
	write(bar+0x50, 0x80)
	if aliased := read(bar + 0x804); aliased != 0x5aa55aa5 {
		t.Fatalf("shared packet RAM size probe returned %#x", aliased)
	}
	endpoint := ethernet.NewSwitch().Connect()
	if err := m.ConnectCisco2600ModuleLAN([]ethernet.Endpoint{endpoint}); err != nil {
		t.Fatal(err)
	}
	write(bar+0x160, 0xffff)
	write(bar+0x148, 0x10)
	write(bar+0x50, 0x93)
	m.cisco2600.pollLAN(c)
	if links, irq := read(bar+0x140), read(bar+0x144); links != 4 || irq != 0x10 {
		t.Fatalf("linkscan status = %#x, IRQ = %#x", links, irq)
	}
	write(bar+0x50, 8)
	if irq := read(bar + 0x144); irq != 0 {
		t.Fatalf("linkscan IRQ after acknowledgment = %#x", irq)
	}

	var descriptor [32]byte
	binary.BigEndian.PutUint32(descriptor[:4], 0x20000)
	binary.BigEndian.PutUint32(descriptor[4:8], 64)
	if err := m.WriteReal(0x10000, descriptor[:]); err != nil {
		t.Fatal(err)
	}
	write(bar+0x174, 0x02020202)
	write(bar+0x100, 1)
	write(bar+0x110, 0x10000)
	write(bar+0x148, 0x180)
	write(bar+0x104, 0x80)
	m.cisco2600.pollLAN(c)
	if done := read(0x10000 + 20); done != 0x80000040 {
		t.Fatalf("DMA descriptor status = %#x", done)
	}
	if status := read(bar + 0x144); status != 0x180 || !m.cisco2600.pci.etherSwitch.interrupt() {
		t.Fatalf("DMA interrupt status = %#x", status)
	}
	write(bar+0x104, 0)
	write(bar+0x104, 4)
	if pending := read(bar + 0x144); pending != 0x80 {
		t.Fatalf("chain acknowledge should preserve descriptor status, got %#x", pending)
	}
	write(bar+0x104, 8)
	if m.cisco2600.pci.etherSwitch.interrupt() {
		t.Fatal("DMA IRQ still asserted after both acknowledgments")
	}

	binary.BigEndian.PutUint32(descriptor[:4], 0x22000)
	binary.BigEndian.PutUint32(descriptor[4:8], 64|bcm5605DMAChain|bcm5605DMAScatter)
	if err := m.WriteReal(0x12000, descriptor[:]); err != nil {
		t.Fatal(err)
	}
	write(bar+0x114, 0x12000)
	write(bar+0x148, 0x600)
	write(bar+0x104, 0x81)
	m.cisco2600.pci.etherSwitch.receiveDMA(c, make([]byte, 60), 2, true)
	if status, metadata := read(0x12000+20), read(0x12000+24); status != 0xe0100040 || metadata != 0x102 {
		t.Fatalf("receive descriptor status = %#x, metadata = %#x", status, metadata)
	}
	if pending := read(bar + 0x144); pending != 0x200 {
		t.Fatalf("receive DMA should raise its descriptor IRQ, got %#x", pending)
	}
	write(bar+0x104, 9)
	if pending := read(bar + 0x144); pending != 0 {
		t.Fatalf("receive DMA IRQ after descriptor acknowledge = %#x", pending)
	}
}

func TestBCM5605PortForwarding(t *testing.T) {
	d := newCisco2600EtherSwitch()
	d.packetPoolReady = true
	var endpoints []ethernet.Endpoint
	var hosts []*ethernet.Port
	for range 4 {
		segment := ethernet.NewSwitch()
		endpoints = append(endpoints, segment.Connect())
		hosts = append(hosts, segment.Connect())
	}
	if err := d.connect(endpoints); err != nil {
		t.Fatal(err)
	}
	const access0, access1, trunk, otherVLAN = 2, 0, 6, 4 // front panel ports 0–3
	for _, port := range []int{access0, access1, trunk} {
		d.tables[bcm5605SChannelTarget{address: bcm5605PortTable + uint32(port), block: 5}] = bcm5605TableEntry{77}
	}
	d.tables[bcm5605SChannelTarget{address: bcm5605PortTable + otherVLAN, block: 5}] = bcm5605TableEntry{88}
	d.updateVLAN(bcm5605TableEntry{}, bcm5605TableEntry{77, 1<<access0 | 1<<access1 | 1<<trunk, 1<<access0 | 1<<access1})
	d.updateVLAN(bcm5605TableEntry{}, bcm5605TableEntry{88, 1 << otherVLAN, 1 << otherVLAN})
	if status := d.readPHY(access0, 1); status&0x24 != 0x24 || d.readPHY(3, 1)&0x24 != 0 {
		t.Fatalf("PHY link did not match the front-panel wiring, status %#x", status)
	}
	frame := make([]byte, 60)
	copy(frame[:14], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 1, 2, 3, 4, 5, 0x08, 0})
	if err := hosts[0].Send(frame); err != nil {
		t.Fatal(err)
	}
	d.pollPorts(nil)
	if got := hosts[1].Receive(); !bytes.Equal(got, frame) {
		t.Fatalf("same-VLAN access frame = %x", got)
	}
	if got := hosts[2].Receive(); len(got) != 64 || !bytes.Equal(got[12:18], []byte{0x81, 0, 0, 77, 8, 0}) {
		t.Fatalf("trunk frame = %x", got)
	}
	if got := hosts[3].Receive(); got != nil {
		t.Fatalf("frame crossed to the other VLAN: %x", got)
	}
	copy(frame[:6], frame[6:12])
	frame[11] = 6
	if err := hosts[2].Send(bcm5605EgressFrame(frame, 77, false, false)); err != nil {
		t.Fatal(err)
	}
	d.pollPorts(nil)
	if got := hosts[0].Receive(); !bytes.Equal(got, frame) {
		t.Fatalf("learned trunk-to-access unicast = %x", got)
	}
	if got := hosts[1].Receive(); got != nil {
		t.Fatalf("learned unicast was flooded: %x", got)
	}
	previousVLAN := d.vlans[77]
	withCPU := previousVLAN
	withCPU[1] |= 1 << bcm5605CPUPort
	d.updateVLAN(previousVLAN, withCPU)
	d.transmitFrame(nil, bcm5605EgressFrame(frame, 77, false, false), 1<<bcm5605LookupPort, 0)
	if got := hosts[0].Receive(); !bytes.Equal(got, frame) {
		t.Fatalf("CPU lookup frame = %x", got)
	}
}
