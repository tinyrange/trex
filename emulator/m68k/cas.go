package m68k

import (
	"encoding/binary"

	"github.com/tinyrange/trex/emulator/cpu"
)

// compareAndSwap executes a read-modify-write inside one instruction.
// The board clock and attached DMA run between instructions.
func (c *CPU) compareAndSwap(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	fields, err := extension(2)
	if err != nil {
		return err
	}
	size := 1 << ((op >> 9 & 3) - 1)
	addresses := c.a
	address, err := c.address(m, &addresses, next, extension, size, op>>3&7, op&7, true)
	if err != nil {
		return err
	}
	var data [4]byte
	if err := m.ReadMemory(uint64(address), data[4-size:], cpu.Read); err != nil {
		return err
	}
	compare, update := fields&7, fields>>6&7
	shift := uint(8 * (4 - size))
	mask := uint32(0xffffffff) >> shift
	actual := binary.BigEndian.Uint32(data[:])
	matches := actual == c.d[compare]&mask
	if matches {
		binary.BigEndian.PutUint32(data[:], c.d[update])
	}
	if matches || c.m040 {
		// The 68040 completes the locked write cycle on a mismatch by
		// writing back the unchanged operand.
		if err := m.WriteMemory(uint64(address), data[4-size:]); err != nil {
			return err
		}
	}
	c.a = addresses
	c.sub(actual<<shift, c.d[compare]<<shift, false)
	if !matches {
		c.d[compare] = c.d[compare]&^mask | actual
	}
	return nil
}

func (c *CPU) compareAndSwapPair(m cpu.Memory, op uint16, extension func(int) (uint32, error)) error {
	extensions, err := extension(4)
	if err != nil {
		return err
	}
	size := 1 << ((op >> 9 & 3) - 1)
	shift := uint(8 * (4 - size))
	mask := uint32(0xffffffff) >> shift
	var address [2]uint64
	var actual, compare, update [2]uint32
	for i, fields := range [2]uint32{extensions >> 16, extensions & 0xffff} {
		reg := fields >> 12 & 7
		address[i] = uint64(c.d[reg])
		if fields&0x8000 != 0 {
			address[i] = uint64(c.a[reg])
		}
		compare[i], update[i] = fields&7, fields>>6&7
		var data [4]byte
		if err := m.ReadMemory(address[i], data[4-size:], cpu.Read); err != nil {
			return err
		}
		actual[i] = binary.BigEndian.Uint32(data[:])
	}

	first := 0
	if actual[0] == c.d[compare[0]]&mask {
		first = 1
	}
	expected := c.d[compare[first]] & mask
	if first == 1 && actual[1] == expected {
		for _, addr := range address {
			if err := m.CheckMemory(addr, size, cpu.Write); err != nil {
				return err
			}
		}
		for i, addr := range address {
			var data [4]byte
			binary.BigEndian.PutUint32(data[:], c.d[update[i]])
			if err := m.WriteMemory(addr, data[4-size:]); err != nil {
				return err
			}
		}
	} else {
		if c.m040 {
			var data [4]byte
			binary.BigEndian.PutUint32(data[:], actual[0])
			if err := m.WriteMemory(address[0], data[4-size:]); err != nil {
				return err
			}
		}
		for i := 1; i >= 0; i-- {
			c.d[compare[i]] = c.d[compare[i]]&^mask | actual[i]
		}
	}
	c.sub(actual[first]<<shift, expected<<shift, false)
	return nil
}
