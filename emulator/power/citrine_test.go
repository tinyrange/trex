package power

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
)

func TestCitrineMMIO(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	const base = 0x80001000
	if err := m.ConfigureCitrine(base, 1, true, true); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	if v, ok := c.Load(base+0x224, 4); !ok || v != 0x80 {
		t.Fatalf("transition to operational %#x, %v", v, ok)
	}
	if !c.Store(base+0x228, 4, 0x80) || !c.Store(base+0x230, 4, 0x01000000) {
		t.Fatal("interrupt clear")
	}
	cp := m.Checkpoint()
	if !c.Store(base+0x22c, 4, 0x01000000) {
		t.Fatal("mask set")
	}
	if v, ok := c.Load(base+0x22c, 4); !ok || v != 0xffffffff {
		t.Fatalf("mask %#x, %v", v, ok)
	}
	if err := m.Restore(cp); err != nil {
		t.Fatal(err)
	}
	if v, ok := c.Load(base+0x22c, 4); !ok || v != 0xfeffffff {
		t.Fatalf("restored mask %#x, %v", v, ok)
	}
	if v, ok := c.Load(base+0x224, 4); !ok || v != 0 {
		t.Fatalf("cleared status %#x, %v", v, ok)
	}
	if err := m.ConfigureCitrine(base, 1, false, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Load(base+0x224, 4); ok {
		t.Fatal("register decoded with PCI memory disabled")
	}
}

func TestCitrineQueueAndInquiry(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	if err := m.CreateTCETable(1, 16); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i < 5; i++ {
		if err := m.WriteTCE(1, i, i<<12|3); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ConfigureCitrine(0x80001000, 1, true, true); err != nil {
		t.Fatal(err)
	}
	req := m.Mem[0x1000:0x1080]
	be := binary.BigEndian
	be.PutUint32(req, 0x1000)
	be.PutUint32(req[8:], 0xffffffff)
	be.PutUint32(req[12:], 0x12340000)
	be.PutUint32(req[52:], 0x2000)
	be.PutUint16(req[56:], 128)
	req[62], req[66] = 1, 0xc4
	be.PutUint32(req[68:], 0x3000)
	be.PutUint16(req[73:], 8)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if got := be.Uint32(m.Mem[0x3000:]); got != 0x12340001 {
		t.Fatalf("first reply %#x", got)
	}
	req[62], req[66], req[67], req[68], req[70] = 0, 0x12, 1, 3, 24
	be.PutUint32(req[32:], 24)
	be.PutUint32(req[44:], 0x1100)
	be.PutUint32(req[48:], 8)
	be.PutUint32(m.Mem[0x1100:], 0x49000018)
	be.PutUint32(m.Mem[0x1104:], 0x4000)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if got := m.Mem[0x4000:0x4004]; !bytes.Equal(got, []byte{0xc, 3, 0, 20}) {
		t.Fatalf("inquiry page header %x", got)
	}
	if m.citrine.responseOffset != 0 || m.citrine.toggle != 0 {
		t.Fatal("ring did not wrap")
	}
	// A notification request holds its buffer without advancing the ring.
	req[62], req[66], req[67] = 2, 0xcf, 2
	be.PutUint16(req[73:], 24)
	before := m.Checkpoint()
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if m.citrine.hcams[0x1000] != 2 || m.citrine.responseOffset != 0 {
		t.Fatal("HCAM did not remain outstanding")
	}
	if err := m.citrineRequest(0x1000); err == nil {
		t.Fatal("duplicate HCAM accepted")
	}
	if err := m.Restore(before); err != nil || len(m.citrine.hcams) != 0 {
		t.Fatalf("restoring pending notification state: %v", err)
	}
	req = m.Mem[0x1000:0x1080]
	req[62], req[66], req[67] = 0, 0x12, 1
	if err := m.WriteTCE(1, 4, 0x4001); err != nil {
		t.Fatal(err)
	}
	if err := m.citrineRequest(0x1000); err == nil {
		t.Fatal("accepted read-only destination TCE")
	}
	if m.citrine.responseOffset != 0 || be.Uint32(m.Mem[0x3000:]) != 0x12340001 {
		t.Fatal("failed DMA advanced queue")
	}
	// RS540-G queries multi-adapter status; the 571A rejects the opcode
	// and transfers no data.
	if err := m.WriteTCE(1, 4, 0x4003); err != nil {
		t.Fatal(err)
	}
	copy(req[66:82], []byte{0xa3, 1, 0, 0, 0, 0, 0, 0, 0, 0xf4, 0, 0, 0, 0, 0, 0})
	be.PutUint32(req[32:], 0xf4)
	be.PutUint32(m.Mem[0x1100:], 0x490000f4)
	clear(m.Mem[0x4000:0x4100])
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if got := be.Uint32(m.Mem[0x2000:]); got>>16 != 0x0520 || be.Uint32(m.Mem[0x2008:]) != 0xf4 || !bytes.Equal(m.Mem[0x4000:0x4100], make([]byte, 256)) {
		t.Fatalf("maintenance in IOASA %x", m.Mem[0x2000:0x200c])
	}
	if m.citrine.responseOffset != 4 {
		t.Fatal("rejected command did not complete")
	}
	recent, total := m.CitrineCompletions()
	if total != 3 || len(recent) != 3 || recent[0].cdb[0] != 0xc4 || recent[2].cdb[0] != 0xa3 || recent[2].resource != 0xffffffff || recent[2].ioasc>>16 != 0x0520 {
		t.Fatalf("completion history %d %+v", total, recent)
	}
}

type citrineFlushProbe struct {
	citrineDiskImage
	flushes int
}

func (p *citrineFlushProbe) Flush() error {
	p.flushes++
	return p.citrineDiskImage.Flush()
}

func TestCitrinePhysicalStorage(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	const table = 1
	if err := m.CreateTCETable(table, 16); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 5; i++ {
		if err := m.WriteTCE(table, i, i<<12|3); err != nil {
			t.Fatal(err)
		}
	}
	media := append(make([]byte, 2048), bytes.Repeat([]byte{0x91, 0x87}, 1024)...)
	optical, err := block.NewFileDevice(bytes.NewReader(media), block.FileDeviceOptions{LogicalBlockSize: 2048})
	if err != nil {
		t.Fatal(err)
	}
	base, _ := block.NewZeroDevice(65536, 512)
	disk, err := blockstar.NewOverlayDevice(base, 65536, 4096)
	if err != nil {
		t.Fatal(err)
	}
	backing := &citrineFlushProbe{citrineDiskImage: citrineDiskImage{disk}}
	if err := m.AttachCitrineStorage(optical, backing); err != nil {
		t.Fatal(err)
	}
	if err := m.ConfigureCitrine(0x80001000, table, true, true); err != nil {
		t.Fatal(err)
	}
	req := m.Mem[0x1000:0x1080]
	be := binary.BigEndian
	be.PutUint32(req, 0x1000)
	be.PutUint32(req[8:], 0xffffffff)
	be.PutUint32(req[52:], 0x2000)
	be.PutUint16(req[56:], 128)
	req[62], req[66] = 1, 0xc4
	be.PutUint32(req[68:], 0x3000)
	be.PutUint16(req[73:], 16)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	req[66] = 0xc5
	be.PutUint16(req[73:], 2048)
	be.PutUint32(req[32:], 2048)
	be.PutUint32(req[44:], 0x1100)
	be.PutUint32(req[48:], 8)
	be.PutUint32(m.Mem[0x1100:], 0x49000800)
	be.PutUint32(m.Mem[0x1104:], 0x4c00)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	config := m.Mem[0x4c00:]
	entry := config[68:132]
	if config[0] != 3 || be.Uint32(entry[4:]) != 0x100 || be.Uint32(entry[8:]) != 1 || entry[20] != 5 {
		t.Fatalf("configuration header and optical entry %x, %x", config[:4], entry)
	}
	hd := config[132:196]
	if be.Uint32(hd[4:]) != 0x600 || be.Uint32(hd[8:]) != 2 || hd[3] != 0 {
		t.Fatalf("AF disk address, handle and subtype %x", hd[:12])
	}
	clear(req[66:82])
	req[62], req[66] = 0, 0x28
	be.PutUint32(req[8:], 1)
	be.PutUint32(req[68:], 1)
	be.PutUint16(req[73:], 1)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.Mem[0x4c00:0x5400], media[2048:]) || be.Uint32(m.Mem[0x2008:]) != 0 {
		t.Fatal("optical READ(10) failed across the PCI TCE boundary")
	}
	// Write one physical sector through independent header and data IOADLs.
	req[66], req[72], req[88] = 0xea, 1, 0x80
	be.PutUint16(req[86:], 1)
	be.PutUint32(req[8:], 2)
	be.PutUint32(req[28:], 520)
	be.PutUint32(req[32:], 0)
	be.PutUint32(req[36:], 0x1100)
	be.PutUint32(req[40:], 16)
	list := m.Mem[0x1100:0x1110]
	be.PutUint32(list, 0x6a000008)
	be.PutUint32(list[4:], 0x4800)
	be.PutUint32(list[8:], 0x69000200)
	be.PutUint32(list[12:], 0x5000)
	copy(m.Mem[0x4800:], "AFHEADER")
	copy(m.Mem[0x5000:], "page data")
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 520)
	if _, err := disk.ReadAt(raw, 520); err != nil || string(raw[:9]) != "page data" || string(raw[512:]) != "AFHEADER" {
		t.Fatalf("AF disk sector %x, header %x: %v", raw[:9], raw[512:], err)
	}
	req[66] = 0xe8
	be.PutUint32(req[32:], 520)
	be.PutUint32(req[48:], 16)
	be.PutUint32(list, 0x49000200)
	be.PutUint32(list[4:], 0x5000)
	be.PutUint32(list[8:], 0x4a000008)
	be.PutUint32(list[12:], 0x4800)
	clear(m.Mem[0x5000:0x5200])
	clear(m.Mem[0x4800:0x4808])
	if err := m.citrineRequest(0x1000); err != nil || !bytes.Equal(m.Mem[0x5000:0x5200], raw[:512]) || !bytes.Equal(m.Mem[0x4800:0x4808], raw[512:]) {
		t.Fatalf("AF sector readback: %v", err)
	}
	req[66] = 0x41
	be.PutUint32(req[28:], 0)
	be.PutUint32(req[32:], 0)
	be.PutUint32(req[40:], 0)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.ReadAt(raw, 520); err != nil || !bytes.Equal(raw, make([]byte, 520)) {
		t.Fatalf("AF disk initialization did not clear the entire physical sector: %v", err)
	}
	// A normal shutdown flushes the physical disk exactly once, posts its
	// completion and requires a slot reset before accepting more commands.
	clear(req[66:82])
	req[62], req[66] = 1, 0xf7
	be.PutUint32(req[8:], 0xffffffff)
	if err := m.citrineRequest(0x1000); err != nil || be.Uint32(m.Mem[0x2000:]) != 0 || backing.flushes != 1 {
		t.Fatalf("normal shutdown: status %x, flushes %d, error %v", m.Mem[0x2000:0x2004], backing.flushes, err)
	}
	if err := m.citrineRequest(0x1000); err != nil || be.Uint32(m.Mem[0x2000:]) != 0x02048000 || backing.flushes != 1 {
		t.Fatalf("request after shutdown: status %x, flushes %d, error %v", m.Mem[0x2000:0x2004], backing.flushes, err)
	}
	if err := m.ConfigureCitrine(0x80001000, table, true, true); err != nil || m.citrine.shutdown || !m.citrine.hasDisk {
		t.Fatalf("adapter reset after shutdown: %v", err)
	}
}

func TestCitrineInstalledFirmwareInventory(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	const count = 23
	raw := make([]byte, 52+16*count)
	be := binary.BigEndian
	be.PutUint32(raw, uint32(len(raw)))
	be.PutUint32(raw[4:], 48)
	be.PutUint32(raw[8:], 0x07130025)
	copy(raw[32:], "IBMAS400 571A")
	be.PutUint32(raw[48:], count)
	for i := 0; i < count; i++ {
		be.PutUint32(raw[52+i*16:], uint32(0xa1000000+i))
	}
	if err := m.LoadCitrineFirmwareDirectory(raw); err != nil {
		t.Fatal(err)
	}
	if err := m.ConfigureCitrine(0x80001000, 1, true, true); err != nil {
		t.Fatal(err)
	}
	query := func(page byte) []byte { return m.citrine.inquiry([]byte{0x12, 1, page, 0, 248, 0}) }
	if got := be.Uint32(query(3)[12:]); got != 0x07130025 {
		t.Fatalf("firmware level %#x", got)
	}
	if !bytes.Equal(query(0xc0)[8:], raw[52:52+240]) || !bytes.Equal(query(0xc1)[8:], raw[52+240:]) {
		t.Fatal("firmware inventory pages")
	}
	be.PutUint32(raw[48:], 65535)
	if err := m.LoadCitrineFirmwareDirectory(raw); err == nil || query(0xc2) != nil {
		t.Fatal("invalid inventory accepted")
	}
}

func TestCitrineLoadEmptyOpticalDrive(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	if err := m.AttachCitrineStorage(nil, nil); err != nil {
		t.Fatal(err)
	}
	drive := &m.citrine.optical
	tur := make([]byte, 6)
	if r, err := drive.Execute(tur); err != nil || r.Status != 2 || r.Sense[12] != 0x3a {
		t.Fatalf("empty drive: %+v %v", r, err)
	}
	media := rpaTestOptical(bytes.Repeat([]byte{7}, 2048))
	if err := m.ChangeCitrineOpticalMedia(media); err != nil {
		t.Fatal(err)
	}
	if r, err := drive.Execute(tur); err != nil || r.Status != 2 || r.Sense[12] != 0x28 {
		t.Fatalf("medium change: %+v %v", r, err)
	}
	if r, err := drive.Execute(tur); err != nil || r.Status != 0 {
		t.Fatalf("loaded drive: %+v %v", r, err)
	}
}

func TestCitrineModeSense(t *testing.T) {
	cdb := []byte{0x1a, 0, 0x3f, 0, 255, 0}
	data := citrineModeSense(cdb).Data
	if len(data) != 43 || data[0] != 42 || !bytes.Equal(data[4:11], []byte{0x24, 1, 0, 0x28, 34, 2, 16}) {
		t.Fatalf("mode page headers %x", data)
	}
	for i := range 2 {
		bus := data[11+16*i:]
		if bus[1] != byte(i) || bus[5] != 7 || bus[6] != 16 || binary.BigEndian.Uint32(bus[8:]) != 1600 {
			t.Fatalf("bus %d: %x", i, bus[:16])
		}
	}
	cdb[2], cdb[4] = 0x68, 24
	mask := citrineModeSense(cdb).Data
	if len(mask) != 24 || mask[0] != 39 || !bytes.Equal(mask[8:], make([]byte, 16)) {
		t.Fatalf("truncated changeable mask %x", mask)
	}
	cdb[2] = 0x23
	if got := citrineModeSense(cdb); got.Status != 2 || got.Sense[12] != 0x24 {
		t.Fatalf("unknown page: %+v", got)
	}
}

func TestCitrineSplitSectorDMA(t *testing.T) {
	// A header can straddle a TCE. Data and metadata descriptors each
	// preserve their own stream order, including across sector boundaries.
	parts := []citrineDMAPart{{size: 5, header: true}, {size: 666}, {size: 11, header: true}, {size: 358}}
	wire := make([]byte, 1040)
	for i := range wire {
		wire[i] = byte(i*23 + 7)
	}
	ok, err := citrineSeparateDMA(parts, len(wire))
	if err != nil || !ok {
		t.Fatal("header stream", err)
	}
	raw := citrineDiskWire(wire, parts, false)
	if !bytes.Equal(raw[:512], wire[5:517]) || !bytes.Equal(raw[512:517], wire[:5]) ||
		!bytes.Equal(raw[517:520], wire[671:674]) || !bytes.Equal(raw[1032:], wire[674:682]) {
		t.Fatal("incorrect physical-sector image")
	}
	if !bytes.Equal(citrineDiskWire(raw, parts, true), wire) {
		t.Fatal("readback changed data or sector metadata")
	}
	parts[0].size--
	if _, err := citrineSeparateDMA(parts, 1040); err == nil {
		t.Fatal("short metadata accepted")
	}
}

func TestCitrineOpticalCheckConditionAutoSense(t *testing.T) {
	m := NewMachine(Config{Memory: 65536})
	if err := m.CreateTCETable(1, 16); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i < 5; i++ {
		if err := m.WriteTCE(1, i, i<<12|3); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.AttachCitrineStorage(nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.ConfigureCitrine(0x80001000, 1, true, true); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	req := m.Mem[0x1000:0x1080]
	be.PutUint32(req, 0x1000)
	be.PutUint32(req[8:], 0xffffffff)
	be.PutUint32(req[52:], 0x2000)
	be.PutUint16(req[56:], 128)
	req[62], req[66] = 1, 0xc4
	be.PutUint32(req[68:], 0x3000)
	be.PutUint16(req[73:], 8)
	if err := m.citrineRequest(0x1000); err != nil {
		t.Fatal(err)
	}
	// TEST UNIT READY to the empty drive: device bus status with sense 02/3A.
	clear(req[56:])
	be.PutUint32(req[8:], 1)
	be.PutUint16(req[56:], 128)
	for _, size := range []uint16{128, 12} {
		be.PutUint16(req[56:], size)
		clear(m.Mem[0x2000:0x2100])
		if err := m.citrineRequest(0x1000); err != nil {
			t.Fatal(err)
		}
		ioasa := m.Mem[0x2000:0x2100]
		if be.Uint32(ioasa) != 0x04448502 || be.Uint16(ioasa[6:]) != 68 {
			t.Fatalf("IOASA header %x", ioasa[:12])
		}
		if size == 12 {
			if be.Uint16(ioasa[4:]) != 12 || !bytes.Equal(ioasa[12:68], make([]byte, 56)) {
				t.Fatalf("short IOASA %x", ioasa[:68])
			}
			continue
		}
		if be.Uint16(ioasa[4:]) != 68 || be.Uint32(ioasa[28:]) != 0x40000000 || be.Uint16(ioasa[44:]) != 18 ||
			ioasa[48] != 0x70 || ioasa[50] != 2 || ioasa[60] != 0x3a {
			t.Fatalf("auto sense %x", ioasa[:68])
		}
	}
	recent, _ := m.CitrineCompletions()
	if last := recent[len(recent)-1]; last.resource != 1 || last.sense != 0x023a00 || last.ioasc != 0x04448502 {
		t.Fatalf("completion %+v", last)
	}
}
