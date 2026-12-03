package sunlabel

import (
	"encoding/binary"
	"testing"
)

func TestVTOC16X86(t *testing.T) {
	var slices [16]Slice
	slices[0] = Slice{Tag: 2, Start: 256, Sectors: 131072}
	slices[8] = Slice{Tag: 1, Flags: 1, Sectors: 256}
	label, err := EncodeVTOC16("i86pc", 641, 8, 32, slices)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	var sum uint16
	for i := 0; i < len(label); i += 2 {
		sum ^= le.Uint16(label[i:])
	}
	if sum != 0 || le.Uint32(label[12:]) != 0x600ddeee || le.Uint16(label[508:]) != 0xdabe || le.Uint16(label[30:]) != 16 || le.Uint16(label[72:]) != 2 || le.Uint32(label[76:]) != 256 || le.Uint32(label[80:]) != 131072 || le.Uint32(label[176:]) != 256 || le.Uint32(label[468:]) != 8 || le.Uint32(label[472:]) != 32 {
		t.Fatal("invalid x86 VTOC label")
	}
	slices[1] = Slice{Start: 641 * 8 * 32, Sectors: 1}
	if _, err := EncodeVTOC16("i86pc", 641, 8, 32, slices); err == nil {
		t.Fatal("accepted slice beyond partition")
	}
}
