package sun2

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

// The FC_MAP aperture selects the register with the low address bits. The
// upper bits address the segment or page in the selected user context.
type controlSpace struct {
	idprom           [32]byte
	enable, busError uint16
	user, supervisor byte
	segments         [8][512]byte
	pages            [256][16]uint32
}

func (c *controlSpace) access(addr uint32, data []byte, write bool) error {
	segment := addr >> 15 & 511
	page := (addr >> 11) & 15
	switch {
	case !write && addr&0xff == 8 && len(data) == 1:
		data[0] = c.idprom[addr>>11&31]
	case addr&0xff == 0 && len(data) == 4:
		p := &c.pages[c.segments[c.user][segment]][page]
		if write {
			*p = binary.BigEndian.Uint32(data)
		} else {
			binary.BigEndian.PutUint32(data, *p)
		}
	case addr&0xff == 5 && len(data) == 1:
		p := &c.segments[c.user][segment]
		if write {
			*p = data[0]
		} else {
			data[0] = *p
		}
	case (addr == 6 || addr == 7) && len(data) == 1:
		p := &c.user
		if addr == 6 {
			p = &c.supervisor
		}
		if write {
			*p = data[0] & 7
		} else {
			data[0] = *p
		}
	case addr == 0xc && len(data) == 2 && !write:
		binary.BigEndian.PutUint16(data, c.busError)
	case addr == 0xe && len(data) == 2:
		if write {
			c.enable = binary.BigEndian.Uint16(data) & 0xff
		} else {
			binary.BigEndian.PutUint16(data, c.enable)
		}
	default:
		return fmt.Errorf("sun2: unsupported FC_MAP access at %#x size %d", addr, len(data))
	}
	return nil
}
func (b *Bus) ReadFunctionCode(fc uint8, address uint32, data []byte) error {
	switch fc {
	case 3:
		return b.mmu.access(address, data, false)
	case 1, 5:
		return b.memoryCycle(uint64(address), len(data), data, cpu.Read, fc == 1)
	case 2, 6:
		return b.memoryCycle(uint64(address), len(data), data, cpu.Execute, fc == 2)
	default:
		return fmt.Errorf("sun2: unsupported read FC %d at %#x", fc, address)
	}
}
func (b *Bus) WriteFunctionCode(fc uint8, address uint32, data []byte) error {
	switch fc {
	case 3:
		return b.mmu.access(address, data, true)
	case 1, 5:
		return b.memoryCycle(uint64(address), len(data), data, cpu.Write, fc == 1)
	default:
		return fmt.Errorf("sun2: unsupported write FC %d at %#x", fc, address)
	}
}
