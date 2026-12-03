package ibmidasd

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestIFSRootIndex(t *testing.T) {
	roots := map[string]uint64{"QP0DSystem Root": 0x15000000, "QOpenSys": 0x17000000, "QASP01": 0x20000000, "QFileSvr.400": 0x1c000000}
	const scan = 0xb0479f87cc849000
	index, err := IFSRootIndex(1<<24, 2<<24, 3<<24, 1, 2, scan, roots)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, index.Size())
	if _, err := index.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	rows := decodedIndexRows(data)
	if len(rows) != 11 || be.Uint16(data[34:]) != 0xef3 || be.Uint64(data[24:]) != 0x80200000ff000000 || be.Uint32(data[0x108:]) != 11 || be.Uint64(data[0x410:]) != 11 {
		t.Fatal("invalid IFS index primary or entry count")
	}
	seen := map[uint32]int{}
	for _, row := range rows {
		if len(row) != 112 {
			t.Fatal("invalid tagged index record length", len(row))
		}
		var units []uint16
		for i := 16; i < 80 && be.Uint16(row[i:]) != 0; i += 2 {
			units = append(units, be.Uint16(row[i:]))
		}
		name := string(utf16.Decode(units))
		kind := be.Uint32(row)
		seen[kind]++
		switch kind {
		case 1:
			if roots[name] == 0 && name != "QASP01.HID" || be.Uint32(row[80:]) != 2 {
				t.Fatal("invalid root declaration", name)
			}
		case 2:
			if roots[name] == 0 || be.Uint64(row[88:]) != roots[name]+0x2200 || row[96] != 4 {
				t.Fatal("invalid tagged directory pointer", name)
			}
		case 6:
			if name != "GLOBAL_SCAN_SIGNATURE" {
				t.Fatal("invalid scan signature", name)
			}
		case 8:
			if name != "" || be.Uint64(row[80:]) != scan {
				t.Fatal("invalid scan record")
			}
		default:
			t.Fatal("unknown entry kind", kind)
		}
	}
	if seen[1] != 5 || seen[2] != 4 || seen[6] != 1 || seen[8] != 1 {
		t.Fatal(seen)
	}
	delete(roots, "QP0DSystem Root")
	if _, err := IFSRootIndex(1<<24, 2<<24, 3<<24, 1, 2, scan, roots); err == nil {
		t.Fatal("accepted missing root")
	}
}
