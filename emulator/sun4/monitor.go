package sun4

import (
	"encoding/binary"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/sunprom"
)

const romvec = 0xffe81000

// MonitorCall handles UNIMP service words only on the replacement monitor's
// reserved page. The following RETL and its delay slot execute normally.
func (b *Bus) MonitorCall(pc, service uint32, args [6]uint32, sp uint32) (uint32, bool, error) {
	if b.user || service > 5 || pc != romvec+0x800+16*service {
		return 0, false, nil
	}
	g := b.segments[b.context][pc>>18&4095]
	pte := b.pages[g][pc>>13&31]
	if pte&(3<<26) != 0 || uint64(pte&0x7ffff)*pageSize+uint64(pc%pageSize) != 16<<20+uint64(pc-0xffd00000) {
		return 0, false, nil
	}
	switch service {
	case 0, 1:
		arg := 1
		next := func() (uint32, error) {
			defer func() { arg++ }()
			if arg < 6 {
				return args[arg], nil
			}
			var raw [4]byte
			err := b.ReadMemory(uint64(sp)+68+uint64(arg)*4, raw[:], cpu.Read)
			return binary.BigEndian.Uint32(raw[:]), err
		}
		return 0, true, sunprom.Console(b, b.console, args[0], service == 1, next)
	case 2, 4:
		n, err := sunprom.DiskRequest(b, b.disk, args[0], args[1], service == 2, true)
		return n, true, err
	case 5:
		b.segments[args[0]&15][args[1]>>18&4095] = uint16(args[2] & 511)
	}
	return 0, true, nil
}
