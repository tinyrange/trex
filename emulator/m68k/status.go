package m68k

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

func (c *CPU) setStatus(value uint16) {
	if (value^c.sr)&0x2000 != 0 {
		if value&0x2000 != 0 {
			c.usp, c.a[7] = c.a[7], c.ssp
		} else {
			c.ssp, c.a[7] = c.a[7], c.usp
		}
	}
	c.sr = value
}

func (c *CPU) moveStatus(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	toStatus := op&0x0400 != 0
	full := op>>8 == 0x40 || op>>8 == 0x46
	if full && c.sr&0x2000 == 0 {
		return fmt.Errorf("m68010: privilege violation")
	}
	value := c.sr
	if !full {
		value &= 0x1f
	}
	reg, mode := op&7, (op>>3)&7
	switch {
	case mode == 0:
		if toStatus {
			value = uint16(c.d[reg])
		} else {
			c.d[reg] = c.d[reg]&0xffff0000 | uint32(value)
		}
	case mode == 7 && reg == 4 && toStatus:
		v, err := extension(2)
		if err != nil {
			return err
		}
		value = uint16(v)
	default:
		addresses := c.a
		addr, err := c.address(m, &addresses, next, extension, 2, mode, reg, !toStatus)
		if err != nil {
			return err
		}
		if !c.m020 && addr&1 != 0 {
			return fmt.Errorf("m68010: address error at %#x", addr)
		}
		var data [2]byte
		if toStatus {
			if err := m.ReadMemory(uint64(addr), data[:], cpu.Read); err != nil {
				return err
			}
			value = binary.BigEndian.Uint16(data[:])
		} else {
			binary.BigEndian.PutUint16(data[:], value)
			if err := m.WriteMemory(uint64(addr), data[:]); err != nil {
				return err
			}
		}
		c.a = addresses
	}
	if toStatus {
		if !full {
			value = c.sr&^0x1f | value&0x1f
		}
		c.setStatus(value)
	}
	return nil
}
