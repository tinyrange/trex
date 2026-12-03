package sun4

import (
	"fmt"
	"github.com/tinyrange/trex/emulator/cpu"
)

func (b *Bus) obio(pa uint64, n int, data []byte, off int, access cpu.Access, check bool) error {
	if access == cpu.Execute {
		return b.fault(uint32(pa), 0x20)
	}
	write := access == cpu.Write
	var reg []byte
	switch {
	case pa >= 0xf0000000 && pa < 0xf0000008 || pa >= 0xf1000000 && pa < 0xf1000008:
		if n != 1 || pa&1 != 0 {
			return fmt.Errorf("sun4: unaligned serial access at %#x size %d", pa, n)
		}
		if !check {
			chip := pa >> 24 & 1
			out := b.console
			if chip == 0 {
				out = nil
			}
			return b.serial[chip].Access(pa&7, data[off:off+1], write, out)
		}
		return nil
	case pa >= 0xf2000000 && pa < 0xf2000800:
		reg = b.eeprom[pa-0xf2000000:]
	case pa >= 0xf3000000 && pa < 0xf3000012:
		if n != 1 {
			return fmt.Errorf("sun4: invalid clock access width %d", n)
		}
		if !check {
			b.clock.Access(pa-0xf3000000, &data[off], write)
		}
		return nil
	case pa >= 0xf4000000 && pa < 0xf4000008:
		reg = b.memerr[pa-0xf4000000:]
	case pa == 0xf6000000 && n == 1:
		if !check {
			if write {
				value := data[off] & 0xf0
				if value&0xa0 == 0xa0 && b.ethernetControl&0x20 == 0 {
					return fmt.Errorf("sun4: unimplemented 82586 channel attention")
				}
				b.ethernetControl = value
			} else {
				data[off] = b.ethernetControl
			}
		}
		return nil
	case pa == 0xf5000000 && n == 1:
		if !check {
			if write {
				b.interrupt = data[off]
			} else {
				data[off] = b.interrupt
			}
		}
		return nil
	case pa >= 0xff1e0000 && pa < 0xff1e0010:
		reg = b.ecc[pa-0xff1e0000:]
	default:
		return b.fault(uint32(pa), 0x20)
	}
	if n > len(reg) {
		return b.fault(uint32(pa), 0x20)
	}
	if !check {
		if write {
			copy(reg, data[off:off+n])
		} else {
			copy(data[off:off+n], reg)
		}
	}
	return nil
}

func (b *Bus) InstructionBoundary() uint8 {
	b.clock.Advance()
	if b.interrupt&1 == 0 {
		return 0
	}
	switch {
	case b.clock.Interrupt() && b.interrupt&0x80 != 0:
		return 14
	case b.serial[0].Interrupt() || b.serial[1].Interrupt():
		return 12
	case b.clock.Interrupt() && b.interrupt&0x20 != 0:
		return 10
	case b.interrupt&8 != 0:
		return 6
	case b.interrupt&4 != 0:
		return 4
	case b.adapter.Interrupt():
		return 3 // VME IRQ2 is wired to SPARC interrupt level 3.
	case b.interrupt&2 != 0:
		return 1
	}
	return 0
}
