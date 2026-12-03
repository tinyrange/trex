package sun2

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/m68k"
)

const (
	pageSize       = 2048
	valid          = 1 << 31
	superRead      = 1 << 30
	superWrite     = 1 << 29
	superExecute   = 1 << 28
	userRead       = 1 << 27
	userWrite      = 1 << 26
	userExecute    = 1 << 25
	referenced     = 1 << 21
	modified       = 1 << 20
	onboardIO      = 1 << 22
	multibusMemory = 2 << 22
	frameMask      = 0xfff
)

// initialize installs the standalone context-zero layout. The monitor reserves
// an invalid PMEG shared by the hole and by all nonkernel contexts. Main RAM
// pages become valid when the machine configuration supplies their storage.
func (c *controlSpace) initialize() {
	c.enable = 0xf1
	// Format 1 Multibus Sun-2, with a locally administered Ethernet address
	// and a deterministic 24-bit serial. Byte 15 completes the XOR checksum.
	c.idprom = [32]byte{0: 1, 1: 1, 2: 2, 7: 1, 14: 1}
	for _, v := range c.idprom[:15] {
		c.idprom[15] ^= v
	}
	for i := range c.segments {
		for j := range c.segments[i] {
			c.segments[i][j] = 255
		}
	}
	group := 0
	for seg := 0; seg < 512; seg++ {
		va := uint32(seg << 15)
		if va >= 0x600000 && va < 0xe00000 || va == 0xea8000 {
			continue
		}
		c.segments[0][seg] = byte(group)
		group++
	}
	c.mapPage(timerBase, onboardIO|0x2800/pageSize)
	c.mapPage(adapterBase, multibusMemory|0x80000/pageSize)

}
func (c *controlSpace) mapPage(va, frame uint32) {
	group := c.segments[0][va>>15]
	c.pages[group][va>>11&15] = valid | superRead | superWrite | superExecute | frame
}

// MapMemory installs physical RAM and its initial monitor mapping. The two
// high ranges are the standalone monitor service page and the Multibus window.
func (b *Bus) MapMemory(ram *cpu.AddressSpace, address uint64, data []byte, access cpu.Access) error {
	end := address + uint64(len(data))
	if address >= 1<<24 || end > 1<<24 || !(end <= 0x600000 || address >= 0xef0000 && end <= 0xef8000 || address >= dmaWindow) {
		return fmt.Errorf("sun2: unsupported monitor backing at %#x size %d", address, len(data))
	}
	physical := address
	// The stand-in monitor occupies reserved onboard memory above guest RAM.
	if address >= 0xef0000 && address < dmaWindow {
		physical = 0x600000 + (address - 0xef0000)
	} else if address >= dmaWindow {
		physical = 0x700000 + (address - dmaWindow)
	}
	if err := ram.Map(physical, data, access); err != nil {
		return err
	}
	for p := uint32(address) &^ (pageSize - 1); uint64(p) < end; p += pageSize {
		b.mmu.mapPage(p, (uint32(physical)/pageSize)+(p/pageSize-uint32(address)/pageSize))
	}
	return nil
}

// resolve converts one virtual page offset to a backing address. The adapter
// lives at Multibus memory 0x80000; a CPU mapping to any alias reaches it.
func (b *Bus) resolve(address uint64, access cpu.Access, user bool) (uint64, *uint32, error) {
	va := uint32(address) & 0xffffff
	ctx := b.mmu.supervisor
	readBit, writeBit, executeBit := uint32(superRead), uint32(superWrite), uint32(superExecute)
	if user {
		ctx = b.mmu.user
		readBit, writeBit, executeBit = userRead, userWrite, userExecute
	}
	group := b.mmu.segments[ctx][va>>15]
	entry := &b.mmu.pages[group][va>>11&15]
	pte := *entry
	if pte&valid == 0 || access&cpu.Read != 0 && pte&readBit == 0 || access&cpu.Execute != 0 && pte&executeBit == 0 || access&cpu.Write != 0 && pte&writeBit == 0 {
		var reason uint16
		if pte&valid != 0 {
			reason = 0x88 // valid translation, protection error
		}
		return 0, nil, b.fault(address, access, user, reason)
	}
	pa := (pte&frameMask)*pageSize + va%pageSize
	switch pte & (3 << 22) {
	case 0:
		// Use a separate backing namespace for onboard memory, including a
		// frame numerically equal to the adapter's standalone address.
		return uint64(pa), entry, nil
	case onboardIO:
		if pa >= 0x1800 && pa < 0x1802 {
			if access != cpu.Read {
				return 0, nil, b.fault(address, access, user, 0x84)
			}
			return uint64(0x1000000 + pa), entry, nil
		}
		if pa >= 0x2000 && pa < 0x2008 {
			return uint64(serialDevice + pa - 0x2000), entry, nil
		}
		if pa >= 0x2800 && pa < 0x2804 {
			return uint64(timerBase + pa - 0x2800), entry, nil
		}
		return 0, nil, b.fault(address, access, user, 0x84)
	case 3 << 22: // no Multibus I/O boards installed
		return 0, nil, b.fault(address, access, user, 0x84)
	case multibusMemory:
		if pa >= 0x80000 && pa < 0x80010 {
			return uint64(adapterBase + pa - 0x80000), entry, nil
		}
		return 0, nil, b.fault(address, access, user, 0x84)
	}
	return 0, nil, fmt.Errorf("sun2: unmapped physical bus at %#x PTE %#08x", va, pte)
}

func (b *Bus) fault(address uint64, access cpu.Access, user bool, reason uint16) *m68k.BusError {
	b.mmu.busError = reason
	fc := uint8(5)
	if user {
		fc = 1
	}
	if access == cpu.Execute {
		fc++
	}
	return &m68k.BusError{Address: uint32(address), FunctionCode: fc, Read: access != cpu.Write, Instruction: access == cpu.Execute}
}

func (b *Bus) memoryCycle(address uint64, size int, p []byte, access cpu.Access, user bool) error {
	if size < 0 || address > 0xffffffff || uint64(size) > 1<<24 {
		return fmt.Errorf("sun2: invalid memory range")
	}
	for check := true; ; check = false {
		for off := 0; off < size; {
			va := address + uint64(off)
			n := min(size-off, pageSize-int(va%pageSize))
			pa, entry, err := b.resolve(va, access, user)
			if err != nil {
				if f, ok := err.(*m68k.BusError); ok {
					f.Size = n
					if p != nil && access == cpu.Write {
						if n == 1 {
							f.Output = uint16(p[off])
						} else {
							f.Output = binary.BigEndian.Uint16(p[off:])
						}
					}
				}
				return err
			}
			onboard := *entry&(3<<22) == 0
			switch {
			case check && onboard:
				err = b.Memory.CheckMemory(pa, n, access)
			case check:
				err = b.checkPhysical(pa, n, access)
			case access == cpu.Write && onboard:
				err = b.Memory.WriteMemory(pa, p[off:off+n])
			case access == cpu.Write:
				err = b.writePhysical(pa, p[off:off+n])
			case onboard:
				err = b.Memory.ReadMemory(pa, p[off:off+n], access)
			default:
				err = b.readPhysical(pa, p[off:off+n], access)
			}
			if err != nil {
				return err
			}
			if !check {
				*entry |= referenced
				if access == cpu.Write {
					*entry |= modified
				}
			}
			off += n
		}
		if !check || p == nil {
			return nil
		}
	}
}
func (b *Bus) CheckMemory(a uint64, n int, access cpu.Access) error {
	return b.memoryCycle(a, n, nil, access, b.userMode)
}
func (b *Bus) ReadMemory(a uint64, p []byte, access cpu.Access) error {
	return b.memoryCycle(a, len(p), p, access, b.userMode)
}
func (b *Bus) WriteMemory(a uint64, p []byte) error {
	return b.memoryCycle(a, len(p), p, cpu.Write, b.userMode)
}
func (b *Bus) SetSupervisor(super bool) { b.userMode = !super }
