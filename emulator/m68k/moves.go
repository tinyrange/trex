package m68k

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

// FunctionCodeMemory receives alternate-space bus cycles from MOVES.
type FunctionCodeMemory interface {
	ReadFunctionCode(fc uint8, address uint32, data []byte) error
	WriteFunctionCode(fc uint8, address uint32, data []byte) error
}

func (c *CPU) moves(memory cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	if c.sr&0x2000 == 0 {
		return fmt.Errorf("m68010: privilege violation")
	}
	bus, ok := memory.(FunctionCodeMemory)
	if !ok {
		return fmt.Errorf("m68010: MOVES needs a function-code bus")
	}
	ext, err := extension(2)
	if err != nil {
		return err
	}
	if ext&0x7ff != 0 {
		return fmt.Errorf("m68010: invalid MOVES extension %#x", ext)
	}
	size := 1 << ((op >> 6) & 3)
	reg := (ext >> 12) & 7
	addresses := c.a
	addr, err := c.address(memory, &addresses, next, extension, size, (op>>3)&7, op&7, true)
	if err != nil {
		return err
	}
	if !c.m020 && size > 1 && addr&1 != 0 {
		return fmt.Errorf("m68010: address error at %#x", addr)
	}
	var data [4]byte
	if ext&0x800 != 0 {
		v := c.d[reg]
		if ext&0x8000 != 0 {
			v = addresses[reg]
		}
		binary.BigEndian.PutUint32(data[:], v)
		if err := bus.WriteFunctionCode(uint8(c.dfc), addr, data[4-size:]); err != nil {
			return err
		}
	} else {
		if err := bus.ReadFunctionCode(uint8(c.sfc), addr, data[4-size:]); err != nil {
			return err
		}
		v := binary.BigEndian.Uint32(data[:])
		shift := uint(8 * (4 - size))
		if ext&0x8000 != 0 {
			addresses[reg] = uint32(int32(v<<shift) >> shift)
		} else {
			c.d[reg] = (c.d[reg] &^ (uint32(0xffffffff) >> shift)) | v
		}
	}
	c.a = addresses
	return nil
}
