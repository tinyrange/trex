package m68k

import (
	"encoding/binary"
	"fmt"
	"github.com/tinyrange/trex/emulator/cpu"
)

// move decodes source extensions before destination extensions. Address-register
// increments are staged so a destination using the same register sees the new EA.
func (c *CPU) move(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	size := [...]int{0, 1, 4, 2}[op>>12]
	addresses := c.a
	src, sm := op&7, (op>>3)&7
	dst, dm := (op>>9)&7, (op>>6)&7
	var buf [4]byte
	var value uint32
	switch {
	case sm == 0:
		value = c.d[src]
	case sm == 1 && size != 1:
		value = addresses[src]
	case sm == 7 && src == 4:
		v, err := extension(max(2, size))
		if err != nil {
			return err
		}
		value = v
	default:
		addr, err := c.address(m, &addresses, next, extension, size, sm, src, false)
		if err != nil {
			return err
		}
		if !c.m020 && size > 1 && addr&1 != 0 {
			return fmt.Errorf("m68010: address error at %#x", addr)
		}
		if err := m.ReadMemory(uint64(addr), buf[4-size:], cpu.Read); err != nil {
			return err
		}
		value = binary.BigEndian.Uint32(buf[:])
	}
	shift := uint((4 - size) * 8)
	mask := uint32(0xffffffff) >> shift
	switch dm {
	case 0:
		c.d[dst] = c.d[dst]&^mask | value&mask
	case 1:
		if size == 1 {
			return fmt.Errorf("m68010: invalid byte MOVEA")
		}
		if size == 2 {
			value = uint32(int16(value))
		}
		addresses[dst] = value
	default:
		addr, err := c.address(m, &addresses, next, extension, size, dm, dst, true)
		if err != nil {
			return err
		}
		if !c.m020 && size > 1 && addr&1 != 0 {
			return fmt.Errorf("m68010: address error at %#x", addr)
		}
		binary.BigEndian.PutUint32(buf[:], value)
		if err := m.WriteMemory(uint64(addr), buf[4-size:]); err != nil {
			return err
		}
	}
	if dm != 1 {
		c.nz(value << shift)
	}
	c.a = addresses
	return nil
}

func (c *CPU) address(m cpu.Memory, addresses *[8]uint32, next *uint32, extension func(int) (uint32, error), size int, mode, reg uint16, destination bool) (uint32, error) {
	stride := uint32(size)
	if reg == 7 && size == 1 {
		stride = 2
	}
	base := addresses[reg]
	switch mode {
	case 2:
		return base, nil
	case 3:
		addresses[reg] += stride
		return base, nil
	case 4:
		addresses[reg] -= stride
		return addresses[reg], nil
	case 5:
		v, err := extension(2)
		return base + uint32(int16(v)), err
	case 6, 7:
		if mode == 7 {
			switch reg {
			case 0:
				v, err := extension(2)
				return uint32(int16(v)), err
			case 1:
				return extension(4)
			case 2, 3:
				if destination {
					break
				}
				base = *next
				if reg == 2 {
					v, err := extension(2)
					return base + uint32(int16(v)), err
				}
			default:
				return 0, fmt.Errorf("m68010: invalid MOVE addressing mode")
			}
			if destination {
				return 0, fmt.Errorf("m68010: invalid MOVE destination")
			}
		}
		ext, err := extension(2)
		if err != nil {
			return 0, err
		}
		index := (ext >> 12) & 7
		v := c.d[index]
		if ext&0x8000 != 0 {
			v = addresses[index]
		}
		if ext&0x800 == 0 {
			v = uint32(int16(v))
		}
		if c.m020 {
			v <<= (ext >> 9) & 3
			if ext&0x100 != 0 {
				if ext&0x80 != 0 {
					base = 0
				}
				if ext&0x40 != 0 {
					v = 0
				}
				displacement := func(size uint32) (uint32, error) {
					switch size {
					case 1:
						return 0, nil
					case 2:
						word, err := extension(2)
						return uint32(int16(word)), err
					case 3:
						return extension(4)
					default:
						return 0, fmt.Errorf("m68020: reserved displacement size")
					}
				}
				bd, err := displacement(ext >> 4 & 3)
				if err != nil {
					return 0, err
				}
				addr := base + bd
				indirect := ext & 7
				if indirect == 0 {
					return addr + v, nil
				}
				outer, err := displacement(indirect & 3)
				if err != nil {
					return 0, err
				}
				if indirect < 4 {
					addr += v
				}
				var pointer [4]byte
				if err := m.ReadMemory(uint64(addr), pointer[:], cpu.Read); err != nil {
					return 0, err
				}
				addr = binary.BigEndian.Uint32(pointer[:]) + outer
				if indirect >= 4 {
					addr += v
				}
				return addr, nil
			}
		}
		return base + v + uint32(int8(ext)), nil
	}
	return 0, fmt.Errorf("m68010: invalid MOVE mode %d", mode)
}
