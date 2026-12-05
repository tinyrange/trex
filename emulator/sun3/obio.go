package sun3

import (
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

func (b *Bus) obio(pa uint64, size int, data []byte, off int, access cpu.Access, check bool) error {
	if size != 1 || access == cpu.Execute {
		return fmt.Errorf("sun3: unsupported OBIO cycle at %#x size %d", pa, size)
	}
	if pa < 8 || pa >= 0x20000 && pa < 0x20008 {
		if pa&1 != 0 {
			return fmt.Errorf("sun3: unaligned SCC port %#x", pa)
		}
		if check {
			return nil
		}
		output := b.console
		if pa < 8 {
			output = nil // keyboard and mouse chip
		}
		return b.serial[pa>>17].Access(pa&7, data[off:off+1], access == cpu.Write, output)
	}
	if pa >= 0x60000 && pa < 0x60012 {
		if !check {
			b.clock.Access(pa-0x60000, &data[off], access == cpu.Write)
		}
		return nil
	}
	var reg *byte
	mask := byte(0xff)
	switch {
	case pa >= 0x40000 && pa < 0x40000+uint64(len(b.eeprom)):
		reg = &b.eeprom[pa-0x40000]
	case pa == 0x80000:
		reg, mask = &b.parity, 0x70
	case pa == 0xa0000:
		reg = &b.interrupt
	default:
		return fmt.Errorf("sun3: unsupported OBIO address %#x", pa)
	}
	if !check {
		if access == cpu.Write {
			*reg = data[off] & mask
		} else {
			data[off] = *reg
		}
	}
	return nil
}

func (b *Bus) SerialRegisters() (a, other [16]byte, master, pending byte) {
	return b.serial[1].Registers()
}

// SerialInput queues characters typed on ttya, the console (SCC 1 channel A).
func (b *Bus) SerialInput(data []byte) { b.serial[1].Receive(data) }
