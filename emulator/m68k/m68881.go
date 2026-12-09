package m68k

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/tinyrange/trex/emulator/cpu"
)

type m68881State struct {
	present, initialized bool
	data                 [8][12]byte
	control              [3]uint32 // FPCR, FPSR, FPIAR
}

// Enable68881 attaches an MC68881 to a 68020. The implemented coprocessor
// instructions cover probes and context transfers, including FMOVEM.
func (c *CPU) Enable68881() { c.fpu.present = c.m020 }

func (c *CPU) coprocessor(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	if op&0xffa0 == 0xf280 { // FBcc.W / FBcc.L, including FNOP
		return c.fpuBranch(m, op, next, extension)
	}
	family := op & 0xffc0
	if family == 0xf200 {
		return c.fpuTransfer(m, op, next, extension)
	}
	if family != 0xf300 && family != 0xf340 {
		return fmt.Errorf("m68881: unsupported opcode %#04x at %#x", op, c.pc)
	}
	if c.sr&0x2000 == 0 {
		if err := c.shortException(m, 8, c.pc, 0); err != nil {
			return err
		}
		*next = c.pc
		return nil
	}
	save := family == 0xf300
	mode, reg := op>>3&7, op&7
	if mode < 2 || save && mode == 3 || !save && mode == 4 {
		return fmt.Errorf("m68881: invalid frame transfer mode %d", mode)
	}
	addresses := c.a
	length := 4
	var frame [28]byte
	if save && c.fpu.initialized {
		length = len(frame)
		binary.BigEndian.PutUint32(frame[:], 0x1f180000)
		binary.BigEndian.PutUint32(frame[24:], 0x70000000)
	}
	address, err := c.address(m, &addresses, next, extension, length, mode, reg, save)
	if err != nil {
		return err
	}
	if save {
		if err := m.WriteMemory(uint64(address), frame[:length]); err != nil {
			return err
		}
	} else {
		if err := c.read(m, address, frame[:4], cpu.Read); err != nil {
			return err
		}
		switch binary.BigEndian.Uint32(frame[:4]) {
		case 0:
			c.fpu.initialized = false
		case 0x1f180000:
			length = len(frame)
			if err := c.read(m, address+4, frame[4:], cpu.Read); err != nil {
				return err
			}
			c.fpu.initialized = true
		default:
			return fmt.Errorf("m68881: unsupported restore frame %#08x", binary.BigEndian.Uint32(frame[:4]))
		}
		if mode == 3 {
			addresses[reg] = address + uint32(length)
		}
	}
	c.a = addresses
	return nil
}

func (c *CPU) fpuTransfer(m cpu.Memory, op uint16, next *uint32, extension func(int) (uint32, error)) error {
	ext, err := extension(2)
	if err != nil {
		return err
	}
	mode, reg := op>>3&7, op&7
	format, fp := ext>>10&7, ext>>7&7
	switch {
	case ext>>13 == 3 && ext&0x7f == 0: // FMOVE FPn,<ea>
		return c.fpuStore(m, mode, reg, next, extension, c.fpu.data[fp], format)
	}
	switch ext >> 13 {
	case 0, 2:
		return c.fpuArithmetic(m, op, ext, next, extension)
	case 4, 5:
		return c.fpuControlTransfer(m, mode, reg, next, extension, uint8(ext>>10)&7, ext&0x2000 != 0)
	case 6, 7:
		save := ext&0x2000 != 0
		listMode := ext >> 11 & 3
		if mode < 2 || mode == 4 && !save || mode == 3 && save || (mode == 4) != (listMode < 2) {
			return fmt.Errorf("m68881: invalid FMOVEM.X addressing mode at %#x", c.pc)
		}
		mask := byte(ext)
		if listMode&1 != 0 {
			mask = byte(c.d[ext>>4&7])
		}
		if mode != 4 {
			mask = bits.Reverse8(mask)
		}
		var data [8 * 12]byte
		length := bits.OnesCount8(mask) * 12
		if save {
			offset := 0
			for i := range c.fpu.data {
				if mask&(1<<i) != 0 {
					offset += copy(data[offset:], c.fpu.data[i][:])
				}
			}
		}
		if err := c.fpuMemoryTransfer(m, mode, reg, next, extension, data[:length], save); err != nil {
			return err
		}
		if !save {
			offset := 0
			for i := range c.fpu.data {
				if mask&(1<<i) != 0 {
					offset += copy(c.fpu.data[i][:], data[offset:])
				}
			}
		}
		c.fpu.initialized = true
		return nil
	default:
		return fmt.Errorf("m68881: unsupported extension %#04x to %#04x at %#x", ext, op, c.pc)
	}
}

func (c *CPU) fpuLoadExtended(register uint32, value [12]byte) {
	value[2], value[3] = 0, 0
	exponent := binary.BigEndian.Uint16(value[:])
	significand := binary.BigEndian.Uint64(value[4:])
	cc := uint32(exponent>>15) << 27
	switch {
	case exponent&0x7fff == 0x7fff:
		if significand&0x7fffffffffffffff == 0 {
			cc |= 1 << 25 // infinity
		} else {
			cc |= 1 << 24 // NaN
		}
	case significand == 0:
		cc |= 1 << 26 // zero, including negative zero
	}
	c.fpu.data[register] = value
	c.fpu.control[1] = c.fpu.control[1]&^0x0f00ff00 | cc
	c.fpu.control[2] = c.pc
	c.fpu.initialized = true
}

func (c *CPU) fpuControlTransfer(m cpu.Memory, mode, reg uint16, next *uint32, extension func(int) (uint32, error), mask byte, save bool) error {
	if mask == 0 || mode == 4 && !save || mode == 3 && save {
		return fmt.Errorf("m68881: invalid FMOVEM.L register list or addressing mode at %#x", c.pc)
	}
	if mode < 2 {
		if bits.OnesCount8(mask) != 1 || mode == 1 && mask != 1 {
			return fmt.Errorf("m68881: invalid direct FMOVE.L at %#x", c.pc)
		}
		register := &c.d[reg]
		if mode == 1 {
			register = &c.a[reg]
		}
		control := &c.fpu.control[2-bits.TrailingZeros8(mask)]
		if save {
			*register = *control
		} else {
			*control = *register
		}
		c.fpu.initialized = true
		return nil
	}
	var data [12]byte
	length := bits.OnesCount8(mask) * 4
	if save {
		offset := 0
		for i, v := range c.fpu.control {
			if mask&(4>>i) != 0 {
				binary.BigEndian.PutUint32(data[offset:], v)
				offset += 4
			}
		}
	}
	if !save && mode == 7 && reg == 4 {
		for offset := 0; offset < length; offset += 4 {
			value, err := extension(4)
			if err != nil {
				return err
			}
			binary.BigEndian.PutUint32(data[offset:], value)
		}
	} else if err := c.fpuMemoryTransfer(m, mode, reg, next, extension, data[:length], save); err != nil {
		return err
	}
	if !save {
		offset := 0
		for i := range c.fpu.control {
			if mask&(4>>i) != 0 {
				c.fpu.control[i] = binary.BigEndian.Uint32(data[offset:])
				offset += 4
			}
		}
	}
	c.fpu.initialized = true
	return nil
}

func (c *CPU) fpuMemoryTransfer(m cpu.Memory, mode, reg uint16, next *uint32, extension func(int) (uint32, error), data []byte, save bool) error {
	addresses := c.a
	address, err := c.address(m, &addresses, next, extension, len(data), mode, reg, save)
	if err != nil {
		return err
	}
	if save {
		err = m.WriteMemory(uint64(address), data)
	} else {
		err = c.read(m, address, data, cpu.Read)
	}
	if err != nil {
		return err
	}
	c.a = addresses
	return nil
}
