package prep

import (
	"encoding/binary"
	"fmt"
)

// Handoff holds the PReP revision 1 residual and indexed NVRAM for an IBM
// 6015 with an ISA bridge at PCI slot 11 and a 53C810 at PCI slot 12.
type Handoff struct {
	Residual []byte
	NVRAM    []byte
}

func words(dst []byte, values ...uint32) {
	for i, v := range values {
		binary.BigEndian.PutUint32(dst[i*4:], v)
	}
}

func pnpVendor(tag byte, payload []byte) []byte {
	out := binary.LittleEndian.AppendUint16([]byte{0x84}, uint16(1+len(payload)))
	return append(append(out, tag), payload...)
}

func busRange(decode, space byte, parent, child, size uint64) []byte {
	b := []byte{decode, 1, space, 0}
	for _, v := range []uint64{parent, child, size} {
		b = binary.LittleEndian.AppendUint64(b, v)
	}
	return pnpVendor(5, b)
}

func busAttributes(hz uint32, slots byte) []byte {
	return pnpVendor(6, append(binary.LittleEndian.AppendUint32(nil, hz), slots))
}

func isaIO(port uint16, size byte) []byte {
	b := binary.LittleEndian.AppendUint16([]byte{0x47, 1}, port)
	return append(binary.LittleEndian.AppendUint16(b, port), 1, size)
}

func planarDevices(residual []byte) {
	le := binary.LittleEndian
	slots := le.AppendUint64(nil, 0x80800000)
	slots = le.AppendUint64(slots, 0x80800000)
	slots = le.AppendUint32(slots, 0)
	for _, slot := range []struct {
		number, dev byte
		irq         uint16
	}{{0, 11, 0xffff}, {0, 12, 0x800d}, {1, 13, 15}, {2, 14, 15}} {
		slots = append(slots, slot.number, slot.dev<<3)
		for _, v := range []uint16{1, slot.irq, 0xffff, 0xffff, 0xffff} {
			slots = le.AppendUint16(slots, v)
		}
	}
	pci := append([]byte{0x75, 1, 0x24, 0x4d, 1, 0x80}, pnpVendor(3, slots)...)
	pci = append(pci, busAttributes(33000000, 2)...)
	pci = append(pci, busRange(1, 1, 0xc0000000, 0, 0x3f000000)...)
	pci = append(pci, busRange(1, 2, 0x80000000, 0, 0x800000)...)
	pci = append(pci, busRange(1, 2, 0x81000000, 0x1000000, 0x3e800000)...)
	pci = append(pci, busRange(1, 3, 0, 0x80000000, 0x80000000)...)
	bridge := []byte{0x75, 1, 0x24, 0x4d, 0, 0x81}
	isa := append(append([]byte{}, bridge...), busAttributes(8250000, 3)...)
	isa = append(isa, busRange(0, 1, 0xc0000000, 0, 0x1000000)...)
	isa = append(isa, busRange(0, 2, 0x80000000, 0, 65536)...)
	lines := []byte{1, 0}
	for i := uint16(0); i < 16; i++ {
		lines = le.AppendUint16(lines, i)
	}
	isa = append(isa, pnpVendor(10, lines)...)
	pic := []byte{0x22, 4, 0}
	for _, port := range []uint16{0x20, 0xa0, 0x4d0} {
		pic = append(pic, isaIO(port, 2)...)
	}
	pic = append(pic, bridge...)
	iack := le.AppendUint64([]byte{3, 32, 0, 0}, 0xbffffff0)
	pic = append(pic, pnpVendor(9, le.AppendUint64(iack, 1))...)
	var dma []byte
	for _, port := range []struct {
		base uint16
		size byte
	}{{0, 16}, {0x80, 32}, {0xc0, 32}, {0x40a, 2}, {0x410, 48}, {0x481, 11}, {0x4d6, 1}} {
		dma = append(dma, isaIO(port.base, port.size)...)
	}
	dma = append(append(dma, 0x2a, 0x10, 4), bridge...)
	devices := []struct {
		bus, id, kind, location, flags, serial uint32
		resources                              []byte
	}{
		{0x80, 0x41d00a03, 0x06040000, 0, 0x2800, 0xffffffff, pci},
		{4, 0x41d00a00, 0x06010000, 11 << 19, 0x2800, 0xffffffff, isa},
		{4, 0x244d000f, 0x01000000, 12 << 19, 0x2380, 0xffffffff, pnpVendor(7, []byte{1, 7})},
		{1, 0x41d00000, 0x08000100, 0, 0x2800, 0xffffffff, pic},
		{1, 0x41d00200, 0x08010100, 0, 0x2800, 0xffffffff, dma},
		{1, 0x41d00501, 0x07000400, 0, 0x2183, 1, []byte{0x22, 0x10, 0, 0x4b, 0xf8, 3, 8}},
		{1, 0x244d0008, 0x08050000, 0, 0x2800, 0xffffffff, append(isaIO(0x74, 2), isaIO(0x77, 1)...)},
	}
	words(residual[0x608:], uint32(len(devices)))
	var pos uint32
	for i, d := range devices {
		end := pos + uint32(len(d.resources)) + 1
		words(residual[0x60c+36*i:], d.bus, d.id, d.serial, d.flags, d.kind, d.location, pos, end, end+1)
		copy(residual[0x2a0c+pos:], append(d.resources, 0x78, 0x78, 0x78))
		pos = end + 2
	}
}

func NewHandoff(memory, pvr, load, size, base uint32, bootDevice string) (*Handoff, error) {
	const residualPages = 0x7000
	end := (uint64(load) + uint64(size) + 4095) &^ 4095
	if load < 0x4000 || size == 0 || load&4095 != 0 || base&4095 != 0 || memory&4095 != 0 || end > uint64(base) || uint64(base)+residualPages > uint64(memory) {
		return nil, fmt.Errorf("PReP: invalid RAM, load or residual extent")
	}
	path := "/pci@80000000/pci1000,1@c,0/"
	switch bootDevice {
	case "disk":
		path += "harddisk@0,0"
	case "cdrom":
		path += "cdrom@2,0"
	default:
		return nil, fmt.Errorf("PReP: unknown boot device %q", bootDevice)
	}
	r := make([]byte, 0x6a0c)
	words(r, uint32(len(r)), 0x00010000)
	copy(r[8:], "IBM PPS Model 6015")
	words(r[0x70:], 4096)
	words(r[0x8c:], 66000000, 33000000, 0, 4000, 32, 4096, 32, 32)
	switch pvr >> 16 {
	case 1:
		words(r[0xac:], 32, 0, 8, 32, 0, 0, 0, 0, 0, 0)
	case 3:
		words(r[0xac:], 16, 1, 0, 0, 8, 2, 32, 8, 2, 32)
	default:
		return nil, fmt.Errorf("PReP: unsupported PVR %#x", pvr)
	}
	words(r[0xf4:], 0x00010001, pvr)
	ranges := [][3]uint32{{0, 0x4000, 4}, {0x4000, load, 16}, {load, uint32(end), 8}, {uint32(end), base, 16}, {base, base + residualPages, 2}, {base + residualPages, memory, 16}}
	var count uint32
	for _, extent := range ranges {
		lo, hi := extent[0], extent[1]
		if hi > lo {
			words(r[0x204+count*12:], extent[2], lo>>12, (hi-lo)>>12)
			count++
		}
	}
	words(r[0x1f8:], memory, memory, count)
	planarDevices(r)
	n := make([]byte, 4096)
	words(n, 0x00040102)
	words(n[0xc4:], 0xf8, 0x908)
	words(n[0xd4:], 0x1000, 0)
	words(n[0xe8:], 0xa00, 0x200)
	copy(n[0xf8:], "fw-boot-device="+path)
	crc := uint16(0xffff)
	for i, b := range n[:0xa00] {
		if i >= 4 && i < 9 {
			continue
		}
		crc ^= uint16(b) << 8
		for bit := 0; bit < 8; bit++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	binary.BigEndian.PutUint16(n[4:], crc)
	binary.BigEndian.PutUint16(n[6:], 0xffff)
	return &Handoff{Residual: r, NVRAM: n}, nil
}
