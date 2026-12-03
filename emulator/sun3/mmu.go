package sun3

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/m68k"
	"github.com/tinyrange/trex/emulator/sunsc"
)

const (
	pageSize    = 8192
	valid       = uint32(1 << 31)
	writeEnable = 1 << 30
	systemOnly  = 1 << 29
	accessed    = 1 << 25
	modified    = 1 << 24
	addrMask    = 1<<28 - 1
)

// The Sun-3 MMU selects one of eight contexts. Each 128 KiB segment names a
// shared group of sixteen 8 KiB hardware page entries.
type mmu struct {
	segment                              [8][2048]byte
	page                                 [256][16]uint32
	context, enable, nextGroup, busError byte
	id                                   [32]byte
}

func (u *mmu) initialize() {
	for i := range u.segment {
		for s := range u.segment[i] {
			u.segment[i][s] = 255
		}
	}
	// Standalone drivers install translations into the monitor's 1 MiB
	// DVMA aperture. Reserve its eight groups with initially invalid pages.
	for i := uint32(0); i < 8; i++ {
		u.segment[0][0x0ff00000>>17+i] = byte(240 + i)
	}
	// The standalone allocator expects low segment N to use PMEG N.
	// It reclaims PMEGs 16..23 for its own I/O window at 2 MiB.
	for i := uint32(0); i < 64; i++ {
		u.segment[0][i] = byte(i)
		u.segment[0][0xf000000>>17+i] = byte(64 + i)
	}
	u.segment[0][rom>>17] = 254
	u.nextGroup = 128
	u.enable = 0xa0
	u.id = [32]byte{1, 0x11, 2, 0, 0, 0, 0, 1, 14: 1}
	for _, v := range u.id[:15] {
		u.id[15] ^= v
	}
}

func (u *mmu) monitorMap(va, pa uint32) error {
	s := &u.segment[0][va>>17&2047]
	if *s == 255 {
		if u.nextGroup == 255 {
			return fmt.Errorf("sun3: monitor page groups exhausted")
		}
		*s = u.nextGroup
		u.nextGroup++
	}
	u.page[*s][va>>13&15] = valid | writeEnable | systemOnly | pa/pageSize
	return nil
}

// MapMemory creates the monitor's initial RAM mappings. Standalone software
// sees low RAM directly and the kernel is linked to an alias at 0x0f000000.
func (b *Bus) MapMemory(ram *cpu.AddressSpace, address uint64, data []byte, access cpu.Access) error {
	end := address + uint64(len(data))
	pa := address
	switch {
	case address < 8<<20 && end <= 8<<20:
	case address >= rom && end <= rom+0x10000:
		pa = 8<<20 + address - rom
	default:
		return fmt.Errorf("sun3: invalid monitor mapping at %#x", address)
	}
	if err := ram.Map(pa, data, access); err != nil {
		return err
	}
	for off := uint64(0); off < uint64(len(data)); off += pageSize {
		if err := b.mmu.monitorMap(uint32(address+off), uint32(pa+off)); err != nil {
			return err
		}
		if address < 8<<20 {
			if err := b.mmu.monitorMap(uint32(0xf000000+address+off), uint32(pa+off)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *Bus) control(a uint32, p []byte, w bool) error {
	u := &b.mmu
	group := &u.segment[u.context][a>>17&2047]
	switch {
	case a>>28 == 0 && !w && len(p) == 1:
		p[0] = u.id[a&31]
	case a>>28 == 1 && len(p) == 4:
		entry := &u.page[*group][a>>13&15]
		if w {
			*entry = binary.BigEndian.Uint32(p)
		} else {
			binary.BigEndian.PutUint32(p, *entry)
		}
	case a>>28 == 2 && len(p) == 1:
		if w {
			*group = p[0]
		} else {
			p[0] = *group
		}
	case a>>28 == 3 && len(p) == 1:
		if w {
			u.context = p[0] & 7
		} else {
			p[0] = u.context
		}
	case a>>28 == 4 && len(p) == 1:
		if w {
			u.enable = p[0]
		} else {
			p[0] = u.enable
		}
	case a>>28 == 6 && len(p) == 1 && !w:
		p[0] = u.busError
		u.busError = 0
	case a>>28 == 7 && w && len(p) == 1:
		// Front-panel diagnostic LEDs.
		b.led = p[0]
	default:
		return fmt.Errorf("sun3: unimplemented control cycle at %#x size %d", a, len(p))
	}
	return nil
}

func (b *Bus) ReadFunctionCode(fc uint8, a uint32, p []byte) error {
	switch fc {
	case 3:
		return b.control(a, p, false)
	case 1, 5:
		return b.cycle(uint64(a), len(p), p, cpu.Read, fc == 1)
	case 2, 6:
		return b.cycle(uint64(a), len(p), p, cpu.Execute, fc == 2)
	}
	return fmt.Errorf("sun3: unknown read function code %d", fc)
}

func (b *Bus) WriteFunctionCode(fc uint8, a uint32, p []byte) error {
	switch fc {
	case 3:
		return b.control(a, p, true)
	case 1, 5:
		return b.cycle(uint64(a), len(p), p, cpu.Write, fc == 1)
	}
	return fmt.Errorf("sun3: unknown write function code %d", fc)
}

func (b *Bus) translate(va uint32, access cpu.Access, user bool) (uint64, *uint32, error) {
	u := &b.mmu
	group := u.segment[u.context][va>>17&2047]
	entry := &u.page[group][va>>13&15]
	fault := func(reason byte) (uint64, *uint32, error) {
		u.busError = reason
		fc := uint8(5)
		if user {
			fc = 1
		}
		if access == cpu.Execute {
			fc++
		}
		return 0, nil, &m68k.BusError{Address: va, FunctionCode: fc, Instruction: access == cpu.Execute, Read: access != cpu.Write}
	}
	if *entry&valid == 0 {
		return fault(0x80)
	}
	if user && *entry&systemOnly != 0 || access&cpu.Write != 0 && *entry&writeEnable == 0 {
		return fault(0x40)
	}
	pa := uint64(*entry&0x7ffff)*pageSize + uint64(va%pageSize)
	switch *entry & (3 << 26) {
	case 0:
		if pa >= 8<<20+0x10000 {
			return fault(0x20)
		}
		return pa, entry, nil
	case 1 << 26:
		switch pa &^ (pageSize - 1) {
		case 0, 0x20000, 0x40000, 0x60000, 0x80000, 0xa0000:
			return pa, entry, nil
		}
		return fault(0x20)
	case 2 << 26:
		if pa&0xffffff >= 0x200000 && pa&0xffffff < 0x201000 {
			// The VME SC board decodes a 4 KiB aperture and selects
			// registers on the low four address lines. SI decodes 2 KiB.
			return pa & 15, entry, nil
		}
		return fault(0x20)
	default:
		return fault(0x20) // no VME D32 responder
	}
}

func (b *Bus) cycle(address uint64, size int, data []byte, access cpu.Access, user bool) error {
	if size < 0 || address > 0xffffffff || uint64(size) > 1<<28 {
		return fmt.Errorf("sun3: invalid address range")
	}
	for check := true; ; check = false {
		for off := 0; off < size; {
			va := uint32(address+uint64(off)) & addrMask
			n := min(size-off, pageSize-int(va%pageSize))
			pa, entry, err := b.translate(va, access, user)
			if err != nil {
				if fault, ok := err.(*m68k.BusError); ok {
					fault.Size = n
				}
				return err
			}
			adapter := *entry&(3<<26) == 2<<26
			switch {
			case *entry&(3<<26) == 1<<26:
				err = b.obio(pa, n, data, off, access, check)
			case adapter && check:
				err = sunsc.Check(pa, n)
			case adapter && access == cpu.Write:
				err = b.adapter.Write(pa, data[off:off+n])
			case adapter:
				err = b.adapter.Read(pa, data[off:off+n])
			case check:
				err = b.Memory.CheckMemory(pa, n, access)
			case access == cpu.Write:
				err = b.Memory.WriteMemory(pa, data[off:off+n])
			default:
				err = b.Memory.ReadMemory(pa, data[off:off+n], access)
			}
			if err != nil {
				return err
			}
			if !check {
				*entry |= accessed
				if access == cpu.Write {
					*entry |= modified
				}
			}
			off += n
		}
		if !check || data == nil {
			return nil
		}
	}
}
func (b *Bus) CheckMemory(a uint64, n int, f cpu.Access) error { return b.cycle(a, n, nil, f, b.user) }
func (b *Bus) ReadMemory(a uint64, p []byte, f cpu.Access) error {
	return b.cycle(a, len(p), p, f, b.user)
}
func (b *Bus) WriteMemory(a uint64, p []byte) error { return b.cycle(a, len(p), p, cpu.Write, b.user) }
func (b *Bus) SetSupervisor(s bool)                 { b.user = !s }

// VME bus-master transfers translate through the upper 1 MiB DVMA window.
// Only onboard RAM may be the target, including on later pages of a transfer.
func (b *Bus) dmaCycle(offset uint32, data []byte, access cpu.Access) error {
	if b.mmu.enable&0x20 == 0 || uint64(offset)+uint64(len(data)) > 1<<20 {
		return fmt.Errorf("sun3: invalid or disabled DVMA window")
	}
	const base = 0x0ff00000
	for i := 0; i < len(data); {
		va := base + offset + uint32(i)
		pa, entry, err := b.translate(va, access, false)
		if err != nil {
			return err
		}
		if *entry&(3<<26) != 0 || pa >= 8<<20 {
			return fmt.Errorf("sun3: unmapped DVMA RAM at %#x", va)
		}
		i += min(len(data)-i, pageSize-int(va%pageSize))
	}
	return b.cycle(uint64(base+offset), len(data), data, access, false)
}
