// Package sun2 implements devices attached to a Sun-2 workstation.
package sun2

import (
	"fmt"
	"io"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/sunsc"
	"github.com/tinyrange/trex/emulator/z8530"
)

const adapterBase = 0xee2800
const dmaWindow = 0xf00000

// Bus routes controller-zero I/O to a Sun SCSI adapter with one disk at ID 0.
// The caller maps RAM used for DMA in the CPU's Multibus memory window.
type Bus struct {
	cpu.Memory
	serial   z8530.Port
	console  io.Writer
	timer    hardclock
	userMode bool
	mmu      controlSpace
	adapter  *sunsc.Controller
}

func NewBus(memory cpu.Memory, media block.Device, console io.Writer) (*Bus, error) {
	if console == nil {
		console = io.Discard
	}
	b := &Bus{Memory: memory, console: console}
	var err error
	b.adapter, err = sunsc.New(media, b.dmaCycle)
	if err != nil {
		return nil, err
	}
	b.mmu.initialize()
	// Boot starts after the monitor initialized ttya for 9600 baud, 8N1:
	// 4.9152 MHz / (2 * 16 * (14+2)).
	b.serial.InitializeConsole()
	return b, nil
}

func register(address uint64, size int) (bool, error) {
	if size < 0 || address > ^uint64(0)-uint64(size) {
		return false, fmt.Errorf("sun2: invalid bus range")
	}
	if address >= 0x1001800 && address+uint64(size) <= 0x1001802 {
		return true, nil
	}
	if address >= serialDevice && address < serialDevice+8 {
		if size != 1 || address&1 != 0 {
			return true, fmt.Errorf("sun2: illegal SCC access at %#x size %d", address, size)
		}
		return true, nil
	}
	if address >= timerBase && address < timerBase+4 {
		if size != 2 || address&1 != 0 {
			return true, fmt.Errorf("sun2: illegal timer access at %#x size %d", address, size)
		}
		return true, nil
	}
	if address >= adapterBase+16 || address+uint64(size) <= adapterBase {
		return false, nil
	}
	return true, sunsc.Check(address-adapterBase, size)
}

func (b *Bus) checkPhysical(address uint64, size int, access cpu.Access) error {
	mapped, err := register(address, size)
	if err != nil {
		return err
	}
	if !mapped {
		return b.Memory.CheckMemory(address, size, access)
	}
	if access&cpu.Execute != 0 {
		return fmt.Errorf("sun2: execution in SCSI registers")
	}
	return nil
}
func (b *Bus) readPhysical(address uint64, p []byte, access cpu.Access) error {
	mapped, err := register(address, len(p))
	if err != nil {
		return err
	}
	if !mapped {
		return b.Memory.ReadMemory(address, p, access)
	}
	if access&cpu.Execute != 0 {
		return fmt.Errorf("sun2: execution in SCSI registers")
	}
	if address >= 0x1001800 && address < 0x1001802 {
		for i := range p {
			p[i] = 0xff
		} // parallel input lines idle high
		return nil
	}
	if address >= serialDevice && address < serialDevice+8 {
		return b.serial.Access(address-serialDevice, p, false, b.console)
	}
	if address == timerBase || address == timerBase+2 {
		return fmt.Errorf("sun2: unsupported timer read at %#x", address)
	}
	return b.adapter.Read(address-adapterBase, p)
}
func (b *Bus) writePhysical(address uint64, p []byte) error {
	mapped, err := register(address, len(p))
	if err != nil {
		return err
	}
	if !mapped {
		return b.Memory.WriteMemory(address, p)
	}
	if address >= serialDevice && address < serialDevice+8 {
		return b.serial.Access(address-serialDevice, p, true, b.console)
	}
	if address == timerBase || address == timerBase+2 {
		return b.timer.write(address == timerBase+2, p)
	}
	return b.adapter.Write(address-adapterBase, p)
}

func (b *Bus) dmaCycle(offset uint32, data []byte, access cpu.Access) error {
	address := uint64(dmaWindow + offset)
	if b.mmu.enable&0x20 == 0 {
		return fmt.Errorf("sun2: board DVMA disabled")
	}
	// The Multibus master uses the DVMA window in context zero. These cycles
	// target onboard RAM and must not recurse into a peripheral's registers.
	for off := 0; off < len(data); {
		va := uint32(address) + uint32(off)
		group := b.mmu.segments[0][va>>15]
		entry := &b.mmu.pages[group][va>>11&15]
		if *entry&valid == 0 || *entry&(3<<22) != 0 || access == cpu.Read && *entry&superRead == 0 || access == cpu.Write && *entry&superWrite == 0 {
			return fmt.Errorf("sun2: invalid DVMA mapping at %#x", va)
		}
		n := min(len(data)-off, pageSize-int(va%pageSize))
		pa := uint64((*entry&frameMask)*pageSize + va%pageSize)
		var err error
		if access == cpu.Read {
			err = b.Memory.ReadMemory(pa, data[off:off+n], cpu.Read)
		} else {
			err = b.Memory.WriteMemory(pa, data[off:off+n])
		}
		if err != nil {
			return err
		}
		*entry |= referenced
		if access == cpu.Write {
			*entry |= modified
		}
		off += n
	}
	return nil
}
