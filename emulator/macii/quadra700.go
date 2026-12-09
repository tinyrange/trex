package macii

import (
	"fmt"
	"io"
	"math/bits"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/dp83932"
	"github.com/tinyrange/trex/emulator/m68k"
	"github.com/tinyrange/trex/emulator/ncr53c96"
	"github.com/tinyrange/trex/emulator/via6522"
	"github.com/tinyrange/trex/scsi"
	"github.com/tinyrange/trex/storage"
)

const quadra700ROMSize = 1 << 20

// NewQuadra700Bus starts with the firmware aperture mastered by the Orwell
// memory controller. The ROM overlay drops on the first high ROM access.
func NewQuadra700Bus(memory *cpu.AddressSpace, ramSize uint64, firmware storage.Reader, disk block.Device) (*Bus, error) {
	if firmware == nil || firmware.Size() != quadra700ROMSize {
		return nil, fmt.Errorf("quadra700: expected a 1 MiB Quadra 700 ROM")
	}
	switch ramSize {
	case 4 << 20, 8 << 20, 20 << 20, 36 << 20, 68 << 20:
	default:
		return nil, fmt.Errorf("quadra700: expected 4, 8, 20, 36 or 68 MiB of RAM")
	}
	chip, err := ncr53c96.New(disk, scsi.DiskIdentity{Vendor: "TREX", Product: "SCSI DISK", Revision: "1.0"}, 0)
	if err != nil {
		return nil, err
	}
	b := &Bus{memory: memory, ramSize: ramSize, quadra700: true, rom: make([]byte, quadra700ROMSize), turboSCSI: chip,
		dafb: &dafb{vram: make([]byte, dafbRAMSize)}}
	if _, err := io.ReadFull(io.NewSectionReader(firmware, 0, firmware.Size()), b.rom); err != nil {
		return nil, err
	}
	if err := memory.Map(0, make([]byte, ramSize), cpu.Read|cpu.Write|cpu.Execute); err != nil {
		return nil, err
	}
	b.ResetPeripherals()
	b.overlay = true
	return b, nil
}

func (b *Bus) decodeQuadra700(addr uint64, size int, access cpu.Access) (int, uint64, error) {
	end := addr + uint64(size)
	if size < 0 || end < addr || end > 1<<32 {
		return 0, 0, fmt.Errorf("quadra700: invalid access at %#08x", addr)
	}
	if b.overlay && end <= quadra700ROMSize || addr >= 0x40000000 && end <= 0x50000000 {
		if access&cpu.Write != 0 {
			// This bank selects read-only ROM. A write completes without
			// driving a write strobe to the ROM or changing the overlay.
			return regionOpenBus, 0, nil
		}
		return regionROM, addr & (quadra700ROMSize - 1), nil
	}
	if end <= 0x40000000 {
		bankA, bankB := b.orwell.end[0], b.orwell.end[1]
		if end <= min(bankA, orwellChunk) || bankA == orwellChunk && end <= min(bankB, b.ramSize) {
			return regionRAM, addr, b.memory.CheckMemory(addr, size, access)
		}
		if addr >= bankA && end <= min(bankB, bankA+b.ramSize-orwellChunk) {
			offset := addr - bankA + orwellChunk
			return regionRAM, offset, b.memory.CheckMemory(offset, size, access)
		}
		if access&cpu.Execute == 0 {
			// The firmware probes for populated DRAM within each bank window.
			return regionOpenBus, 0, nil
		}
	}
	if addr >= 0x51000000 && end <= 0x52000000 && access == cpu.Read {
		// The ROM uses this unselected I/O bank between VIA reads.
		return regionOpenBus, 0, nil
	}
	if access&cpu.Execute == 0 {
		mmio := addr &^ 0x00fc0000
		switch {
		case mmio >= 0x50000000 && mmio < 0x50004000 && size <= 4:
			return regionVIA, (mmio >> 9) & 31, nil
		case mmio >= 0x5000c000 && mmio < 0x5000e000 && size <= 2:
			return regionSCC, (mmio&2)<<1 | (mmio&4)>>1, nil
		case mmio >= 0x5000e000 && mmio+uint64(size) <= 0x5000f000:
			return regionOrwell, mmio - 0x5000e000, nil
		case mmio >= 0x5000f000 && mmio+uint64(size) <= 0x5000f100:
			return regionTurboSCSI, mmio - 0x5000f000, nil
		case mmio >= 0x5000f100 && mmio+uint64(size) <= 0x5000f102:
			return regionTurboSCSIDMA, 0, nil
		case mmio >= 0x50014000 && mmio+uint64(size) <= 0x50016000:
			return regionASC, mmio - 0x50014000, nil
		case mmio >= 0x5001e000 && mmio < 0x50020000 && size <= 2:
			return regionIWM, (mmio >> 9) & 15, nil
		case addr >= 0xf9000000 && end <= 0xf9000000+dafbRAMSize:
			return regionDAFBRAM, addr - 0xf9000000, nil
		case addr >= 0xf9800000 && end <= 0xf9800400:
			return regionDAFBControl, addr - 0xf9800000, nil
		case mmio >= 0x50008000 && mmio+uint64(size) <= 0x50008008 && access == cpu.Read:
			return regionEthernetPROM, mmio - 0x50008000, nil
		case mmio >= 0x5000a000 && mmio+uint64(size) <= 0x5000b100:
			return regionSONIC, mmio - 0x5000a000, nil
		}
	}
	return 0, 0, b.quadraBusError(addr, size, access)
}

func quadraEthernetPROM() [8]byte {
	address := [...]byte{0, 5, 2, 'T', 'R', 'X'}
	var prom [8]byte
	prom[7] = 0xff
	for i, value := range address {
		prom[i] = bits.Reverse8(value)
		prom[7] ^= prom[i]
	}
	return prom
}

func (b *Bus) accessSONIC(offset uint64, data []byte, write bool) {
	wasIRQ := b.sonic.Interrupt()
	bus := dp83932.Bus{DMA: b.sonicDMA, BigEndian: true, Cycles: b.boardTicks}
	for len(data) > 0 {
		index, lane := uint32(offset>>2), int(offset&3)
		count := min(len(data), 4-lane)
		if index < 64 {
			if write {
				var value, mask uint16
				for i, octet := range data[:count] {
					if i+lane >= 2 {
						shift := (3 - i - lane) * 8
						value |= uint16(octet) << shift
						mask |= 0xff << shift
					}
				}
				if mask != 0 {
					b.sonic.Write(bus, index, value, mask)
				}
			} else {
				value := b.sonic.Read(index, b.boardTicks)
				bytes := [4]byte{0, 0, byte(value >> 8), byte(value)}
				copy(data, bytes[lane:lane+count])
			}
		} else if !write {
			clear(data[:count])
		}
		data, offset = data[count:], offset+uint64(count)
	}
	if b.sonic.Interrupt() && !wasIRQ && !b.dafb.interrupt() {
		b.via[1].Signal(via6522.CA1)
	}
}

func (b *Bus) sonicDMA(address uint32, data []byte, toGuest bool) bool {
	access := cpu.Read
	if toGuest {
		access = cpu.Write
	}
	region, offset, err := b.decodeQuadra700(uint64(address), len(data), access)
	if err != nil || region != regionRAM {
		return false
	}
	if toGuest {
		return b.memory.WriteMemory(offset, data) == nil
	}
	return b.memory.ReadMemory(offset, data, cpu.Read) == nil
}

func (b *Bus) quadraBusError(addr uint64, size int, access cpu.Access) error {
	fc := uint8(1)
	if access&cpu.Execute != 0 {
		fc = 2
	}
	if b.supervisor {
		fc |= 4
	}
	return &m68k.BusError{Address: uint32(addr), FunctionCode: fc, Read: access&cpu.Write == 0,
		Instruction: access&cpu.Execute != 0, Size: size}
}
