package sun2

import (
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/sunprom"
)

// FirmwareCall implements the console entry points in TinyRangeX's replacement
// Sun-2 monitor. The private line-A instructions are recognized only in that
// monitor's physical service page, even if the guest changes the page map.
func (b *Bus) FirmwareCall(pc uint32, op uint16, sp uint32) (bool, error) {
	if op != 0xa000 && op != 0xa001 {
		return false, nil
	}
	expected := 0x600800 + uint64(op&1)*4
	pa, pte, err := b.resolve(uint64(pc), cpu.Execute, false)
	if err != nil || *pte&(3<<22) != 0 || pa != expected {
		return false, nil
	}
	return true, sunprom.WriteConsole(b, b.console, sp, op == 0xa001)
}
