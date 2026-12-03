package acpi

import (
	"encoding/binary"
	"fmt"
)

type PCIInterrupt struct {
	Device, Pin uint8
	Interrupt   uint32
}
type PCIRoot struct {
	// Legacy selects PCI configuration mechanism 1 instead of ECAM.
	Legacy                 bool
	Segment                uint16
	FirstBus, LastBus      uint8
	MemoryBase, MemorySize uint64
	Interrupts             []PCIInterrupt
}

// PCIFunctionAML names an enumerable function below PCI0. Child scopes can
// then describe fixed devices reached through that function's bridge.
func PCIFunctionAML(name string, device, function uint8) ([]byte, error) {
	if err := acpiNameString("PCI function name", name, 4, 4); err != nil {
		return nil, err
	}
	if device > 31 || function > 7 {
		return nil, fmt.Errorf("invalid PCI address %d.%d", device, function)
	}
	parent, err := acpiAbsoluteName(`\_SB.PCI0`)
	if err != nil {
		return nil, err
	}
	body := append([]byte(name), amlName("_ADR", amlInteger(uint64(device)<<16|uint64(function)))...)
	return amlPackage([]byte{0x10}, append(parent, amlPackage([]byte{0x5b, 0x82}, body)...)), nil
}

func PCIConfiguration(base uint64, segment uint16, first, last uint8) ([]byte, error) {
	if base&0xfffff != 0 || first > last || base+(uint64(last)+1)*0x100000 < base {
		return nil, fmt.Errorf("invalid ECAM range")
	}
	body := make([]byte, 24)
	binary.LittleEndian.PutUint64(body[8:], base)
	binary.LittleEndian.PutUint16(body[16:], segment)
	body[18], body[19] = first, last
	return Table("MCFG", body, 1, "TREXOS", "PCI ECAM", 1, "TREX", 1)
}

func amlPackage(op []byte, body []byte) []byte {
	out := append([]byte(nil), op...)
	out = append(out, acpiPackageLength(len(body))...)
	return append(out, body...)
}
func amlInteger(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	if v == 1 {
		return []byte{1}
	}
	if v <= 0xffffffff {
		return binary.LittleEndian.AppendUint32([]byte{0x0c}, uint32(v))
	}
	return binary.LittleEndian.AppendUint64([]byte{0x0e}, v)
}
func amlName(name string, value []byte) []byte { return append(append([]byte{8}, name...), value...) }

// AML describes a PCI root with a fixed memory window and INTx routing.
// Legacy roots also expose the conventional 16-bit I/O window.
// Interrupt pins use the ACPI numbering (0=INTA through 3=INTD).
func (p PCIRoot) AML() ([]byte, error) {
	if p.FirstBus > p.LastBus || p.MemorySize == 0 || p.MemoryBase+p.MemorySize < p.MemoryBase || len(p.Interrupts) > 255 {
		return nil, fmt.Errorf("invalid PCI root resources")
	}
	body := []byte("PCI0")
	ids := []struct{ name, value string }{{"_HID", "PNP0A08"}, {"_CID", "PNP0A03"}}
	if p.Legacy {
		ids = []struct{ name, value string }{{"_HID", "PNP0A03"}}
	}
	for _, id := range ids {
		v, _ := acpiEISAID(id.value)
		body = append(body, amlName(id.name, amlInteger(uint64(v)))...)
	}
	for _, v := range []struct {
		name  string
		value uint64
	}{{"_SEG", uint64(p.Segment)}, {"_BBN", uint64(p.FirstBus)}, {"_UID", 0}, {"_CCA", 1}} {
		body = append(body, amlName(v.name, amlInteger(v.value))...)
	}
	bus := []byte{0x88, 13, 0, 2, 0x0c, 0}
	for _, v := range []uint16{0, uint16(p.FirstBus), uint16(p.LastBus), 0, uint16(p.LastBus) - uint16(p.FirstBus) + 1} {
		bus = binary.LittleEndian.AppendUint16(bus, v)
	}
	resources := bus
	end := p.MemoryBase + p.MemorySize - 1
	// Prefer DWord descriptors for windows that fit below 4 GiB. Older
	// ACPI PCI roots (including Lion's AppleACPIPlatform) ignore QWord
	// memory windows while accepting the equivalent DWord producer range.
	if end <= 0xffffffff && p.MemorySize <= 0xffffffff {
		resources = append(resources, 0x87, 23, 0, 0, 0x0c, 1)
		for _, v := range []uint32{0, uint32(p.MemoryBase), uint32(end), 0, uint32(p.MemorySize)} {
			resources = binary.LittleEndian.AppendUint32(resources, v)
		}
	} else {
		resources = append(resources, 0x8a, 43, 0, 0, 0x0c, 1)
		for _, v := range []uint64{0, p.MemoryBase, end, 0, p.MemorySize} {
			resources = binary.LittleEndian.AppendUint64(resources, v)
		}
	}
	if p.Legacy {
		// Use Word I/O producer descriptors for the 16-bit port aperture.
		// Apple's legacy ACPI PCI roots ignore DWord I/O descriptors even
		// though they accept DWord memory. Split around configuration
		// mechanism 1's CF8-CFF ports, which are not PCI child resources.
		// Both lengths fit in 16 bits (unlike the entire 64 KiB window).
		for _, window := range [][2]uint16{{0, 0xcf7}, {0xd00, 0xffff}} {
			resources = append(resources, 0x88, 13, 0, 1, 0x0c, 3)
			for _, v := range []uint16{0, window[0], window[1], 0, window[1] - window[0] + 1} {
				resources = binary.LittleEndian.AppendUint16(resources, v)
			}
		}
	}
	resources = append(resources, 0x79, 0)
	buffer := append(amlInteger(uint64(len(resources))), resources...)
	body = append(body, amlName("_CRS", amlPackage([]byte{0x11}, buffer))...)
	routes := []byte{byte(len(p.Interrupts))}
	for _, r := range p.Interrupts {
		if r.Device > 31 || r.Pin > 3 {
			return nil, fmt.Errorf("invalid PCI interrupt route")
		}
		row := []byte{4}
		for _, v := range []uint64{uint64(r.Device)<<16 | 0xffff, uint64(r.Pin), 0, uint64(r.Interrupt)} {
			row = append(row, amlInteger(v)...)
		}
		routes = append(routes, amlPackage([]byte{0x12}, row)...)
	}
	body = append(body, amlName("_PRT", amlPackage([]byte{0x12}, routes))...)
	scope := append([]byte{'\\', '_', 'S', 'B', '_'}, amlPackage([]byte{0x5b, 0x82}, body)...)
	return amlPackage([]byte{0x10}, scope), nil
}
