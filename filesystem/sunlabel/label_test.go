package sunlabel

import (
	"encoding/binary"
	"testing"
)

func TestSunLabelGeometryAndPartitions(t *testing.T) {
	parts := [8]Partition{0: {0, 128}, 2: {0, 512}, 7: {2, 256}}
	label, err := Encode("Sun-2", 4, 4, 32, parts)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if string(label[:5]) != "Sun-2" || be.Uint16(label[432:]) != 4 || be.Uint16(label[436:]) != 4 || be.Uint16(label[438:]) != 32 || be.Uint16(label[508:]) != 0xdabe || be.Uint32(label[500:]) != 2 || be.Uint32(label[504:]) != 256 {
		t.Fatalf("incorrect label geometry or partition h")
	}
	var xor uint16
	for i := 0; i < 512; i += 2 {
		xor ^= be.Uint16(label[i:])
	}
	if xor != 0 {
		t.Fatalf("label checksum %#x", xor)
	}
	parts[7].Sectors++
	if _, err := Encode("Sun-2", 4, 4, 32, parts); err == nil {
		t.Fatal("partition extended beyond disk")
	}
}
