package m68k

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

type aluOp uint8

const (
	orOp aluOp = iota
	andOp
	subOp
	addOp
	xorOp
	negOp
	notOp
)

// alter applies an integer operation to one data-alterable effective address.
// The address increment and condition codes commit only after a successful write.
func (c *CPU) alter(m cpu.Memory, operation aluOp, source uint32, op uint16, size int, next *uint32, extension func(int) (uint32, error)) error {
	var err error
	mode, reg := op>>3&7, op&7
	addresses := c.a
	value := c.d[reg]
	var addr uint32
	var data [4]byte
	if mode != 0 {
		addr, err = c.address(m, &addresses, next, extension, size, mode, reg, true)
		if err != nil {
			return err
		}
		if !c.m020 && size > 1 && addr&1 != 0 {
			return fmt.Errorf("m68010: address error at %#x", addr)
		}
		if err := m.ReadMemory(uint64(addr), data[4-size:], cpu.Read); err != nil {
			return err
		}
		value = binary.BigEndian.Uint32(data[:])
	}
	old := value
	switch operation {
	case orOp:
		value |= source
	case andOp:
		value &= source
	case subOp:
		value -= source
	case addOp:
		value += source
	case xorOp:
		value ^= source
	case negOp:
		value = -value
	case notOp:
		value = ^value
	}
	shift := uint(8 * (4 - size))
	if mode == 0 {
		mask := uint32(0xffffffff) >> shift
		c.d[reg] = c.d[reg]&^mask | value&mask
	} else {
		binary.BigEndian.PutUint32(data[:], value)
		if err := m.WriteMemory(uint64(addr), data[4-size:]); err != nil {
			return err
		}
		c.a = addresses
	}
	switch operation {
	case negOp:
		c.sub(0, old<<shift, true)
	case subOp:
		c.sub(old<<shift, source<<shift, true)
	case addOp:
		c.addLong(old<<shift, source<<shift)
	default:
		c.nz(value << shift)
	}
	return nil
}

// sourceOperand reads a data or address operand and stages auto-increments in addresses.
func (c *CPU) sourceOperand(m cpu.Memory, addresses *[8]uint32, mode, reg uint16, size int, next *uint32, extension func(int) (uint32, error)) (uint32, error) {
	switch {
	case mode == 0:
		return c.d[reg], nil
	case mode == 1 && size != 1:
		return addresses[reg], nil
	case mode == 7 && reg == 4:
		return extension(max(size, 2))
	}
	addr, err := c.address(m, addresses, next, extension, size, mode, reg, false)
	if err != nil {
		return 0, err
	}
	if !c.m020 && size > 1 && addr&1 != 0 {
		return 0, fmt.Errorf("m68010: address error at %#x", addr)
	}
	var data [4]byte
	if err := m.ReadMemory(uint64(addr), data[4-size:], cpu.Read); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(data[:]), nil
}

func (c *CPU) binaryALU(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	group, opmode := op>>12, (op>>6)&7
	mode, reg, dst := op>>3&7, op&7, op>>9&7
	if opmode&3 == 3 { // ADDA, SUBA or CMPA
		size := 2
		if opmode == 7 {
			size = 4
		}
		value, err := c.sourceOperand(m, &c.a, mode, reg, size, next, extension)
		if err != nil {
			return err
		}
		if size == 2 {
			value = uint32(int16(value))
		}
		switch group {
		case 9:
			c.a[dst] -= value
		case 11:
			c.sub(c.a[dst], value, false)
		case 13:
			c.a[dst] += value
		}
		return nil
	}
	size := 1 << (opmode & 3)
	operation := [...]aluOp{orOp, subOp, 0, xorOp, andOp, addOp}[group-8]
	if opmode&4 != 0 {
		return c.alter(m, operation, c.d[dst], op, size, next, extension)
	}
	value, err := c.sourceOperand(m, &c.a, mode, reg, size, next, extension)
	if err != nil {
		return err
	}
	if group == 11 { // CMP
		shift := uint(8 * (4 - size))
		c.sub(c.d[dst]<<shift, value<<shift, false)
		return nil
	}
	return c.alter(m, operation, value, dst, size, next, extension)
}

func (c *CPU) bitOperation(m cpu.Memory, op uint16, bit uint32, next *uint32, extension func(int) (uint32, error)) error {
	mode, reg, operation := op>>3&7, op&7, op>>6&3
	value, mask := c.d[reg], uint32(1)<<(bit&31)
	addresses := c.a
	var addr uint32
	if mode != 0 {
		var err error
		addr, err = c.address(m, &addresses, next, extension, 1, mode, reg, operation != 0)
		if err != nil {
			return err
		}
		var data [1]byte
		if err := m.ReadMemory(uint64(addr), data[:], cpu.Read); err != nil {
			return err
		}
		value, mask = uint32(data[0]), 1<<(bit&7)
	}
	old := value
	switch operation {
	case 1:
		value ^= mask
	case 2:
		value &^= mask
	case 3:
		value |= mask
	}
	if operation != 0 {
		if mode == 0 {
			c.d[reg] = value
		} else if err := m.WriteMemory(uint64(addr), []byte{byte(value)}); err != nil {
			return err
		}
	}
	c.a = addresses
	c.sr &^= 4
	if old&mask == 0 {
		c.sr |= 4
	}
	return nil
}

// extendRegister propagates carry/borrow and cumulative Z across a multiword add/subtract.
func (c *CPU) extendRegister(op uint16) {
	shift := uint(8 * (4 - (1 << (op >> 6 & 3))))
	mask := uint32(0xffffffff) >> shift
	dst := op >> 9 & 7
	left, right := c.d[dst]&mask, c.d[op&7]&mask
	x := uint32(c.sr >> 4 & 1)
	wasZero := c.sr&4 != 0
	result := left + right + x
	carry := uint64(left)+uint64(right)+uint64(x) > uint64(mask)
	overflowBits := ^(left ^ right) & (left ^ result)
	if op>>12 == 9 {
		result = left - right - x
		carry = uint64(left) < uint64(right)+uint64(x)
		overflowBits = (left ^ right) & (left ^ result)
	}
	c.d[dst] = c.d[dst]&^mask | result&mask
	c.nz(result << shift)
	c.sr &^= 16
	if carry {
		c.sr |= 17
	}
	if !wasZero {
		c.sr &^= 4
	}
	if int32(overflowBits<<shift) < 0 {
		c.sr |= 2
	}
}
