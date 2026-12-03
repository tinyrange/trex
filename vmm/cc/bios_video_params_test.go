package cc

import (
	"encoding/binary"
	"testing"
)

func TestVGASavePointerTableDescribesTextMode(t *testing.T) {
	p := pc{ram: make([]byte, 1<<20)}
	p.installVideoParameters()
	far := func(offset int) int {
		pointer := binary.LittleEndian.Uint32(p.ram[offset:])
		return int(pointer>>16)*16 + int(uint16(pointer))
	}
	table := far(far(0x4a8))
	for _, tc := range []struct{ index, height int }{{3, 8}, {22, 14}, {24, 16}} {
		entry := p.ram[table+64*tc.index:][:64]
		if entry[0] != 80 || entry[1] != 24 || int(entry[2]) != tc.height || entry[5+1] != 3 || entry[55+6] != 0x0e || entry[55+8] != 0xff {
			t.Fatalf("invalid VGA text parameters at index %d: %x", tc.index, entry)
		}
	}
}
