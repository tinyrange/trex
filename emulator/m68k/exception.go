package m68k

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

// BusError signals a completed bus cycle for which the board asserted BERR.
type BusError struct {
	Address           uint32
	FunctionCode      uint8
	Read, Instruction bool
	Size              int
	Output            uint16
}

func (e *BusError) Error() string {
	return fmt.Sprintf("m68010: bus error at %#x FC %d", e.Address, e.FunctionCode)
}

// busException stacks the MC68010 format-8 frame and dispatches vector 2.
// The emulator has no instruction prefetch queue. The saved PC identifies
// the instruction at which execution can restart.
func (c *CPU) busException(m cpu.Memory, fault *BusError) error {
	if c.m020 {
		var frame [32]byte
		binary.BigEndian.PutUint16(frame[:], c.sr)
		binary.BigEndian.PutUint32(frame[2:], c.pc)
		binary.BigEndian.PutUint16(frame[6:], 0xa008)
		ssw := uint16(fault.FunctionCode)
		if fault.Instruction {
			ssw |= 0x5000
		} else {
			ssw |= 0x0100
		}
		if fault.Read {
			ssw |= 0x40
		}
		if fault.Size == 1 {
			ssw |= 0x10
		} else if fault.Size == 2 {
			ssw |= 0x20
		}
		binary.BigEndian.PutUint16(frame[10:], ssw)
		binary.BigEndian.PutUint32(frame[16:], fault.Address)
		binary.BigEndian.PutUint32(frame[24:], uint32(fault.Output))
		c.setStatus(c.sr&^0xc000 | 0x2000)
		if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
			bus.SetSupervisor(true)
		}
		sp := c.a[7] - 32
		if err := m.WriteMemory(uint64(sp), frame[:]); err != nil {
			return fmt.Errorf("m68020: double fault stacking %v: %w", fault, err)
		}
		c.a[7] = sp
		if err := c.read(m, c.vbr+8, frame[:4], cpu.Read); err != nil {
			return fmt.Errorf("m68020: bus error vector fetch: %w", err)
		}
		c.pc = binary.BigEndian.Uint32(frame[:4])
		return nil
	}
	var frame [58]byte
	binary.BigEndian.PutUint16(frame[:], c.sr)
	binary.BigEndian.PutUint32(frame[2:], c.pc)
	binary.BigEndian.PutUint16(frame[6:], 0x8008)
	ssw := uint16(fault.FunctionCode)
	if fault.Instruction {
		ssw |= 1 << 13
	} else {
		ssw |= 1 << 12
	}
	if fault.Read {
		ssw |= 1 << 8
	}
	if fault.Size == 1 {
		ssw |= 1 << 9
	}
	binary.BigEndian.PutUint16(frame[8:], ssw)
	binary.BigEndian.PutUint32(frame[10:], fault.Address)
	binary.BigEndian.PutUint16(frame[16:], fault.Output)
	c.setStatus(c.sr&^0x8000 | 0x2000)
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(true)
	}
	sp := c.a[7] - uint32(len(frame))
	// The three reserved words in a format-8 frame do not receive bus writes.
	for _, r := range [][2]int{{0, 14}, {16, 18}, {20, 22}, {24, len(frame)}} {
		if err := m.WriteMemory(uint64(sp)+uint64(r[0]), frame[r[0]:r[1]]); err != nil {
			return fmt.Errorf("m68010: double bus fault stacking %v: %w", fault, err)
		}
	}
	c.a[7] = sp
	var vector [4]byte
	if err := c.read(m, c.vbr+8, vector[:], cpu.Read); err != nil {
		return fmt.Errorf("m68010: double bus fault fetching vector for %v: %w", fault, err)
	}
	c.pc = binary.BigEndian.Uint32(vector[:])
	return nil
}

// shortException delivers a format-zero exception, switching to the supervisor
// stack before the frame write. Autovectored interrupts use vectors 25..31.
func (c *CPU) shortException(m cpu.Memory, vector uint16, pc uint32, level uint8) error {
	var frame [8]byte
	binary.BigEndian.PutUint16(frame[:], c.sr)
	binary.BigEndian.PutUint32(frame[2:], pc)
	binary.BigEndian.PutUint16(frame[6:], vector*4)
	status := c.sr&^0x8000 | 0x2000
	if level != 0 {
		status = status&^0x0700 | uint16(level)<<8
	}
	c.setStatus(status)
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(true)
	}
	sp := c.a[7] - 8
	if err := m.WriteMemory(uint64(sp), frame[:]); err != nil {
		return fmt.Errorf("m68010: stacking exception %d: %w", vector, err)
	}
	c.a[7] = sp
	if err := c.read(m, c.vbr+uint32(vector)*4, frame[:4], cpu.Read); err != nil {
		return err
	}
	c.pc = binary.BigEndian.Uint32(frame[:4])
	return nil
}

func (c *CPU) returnException(m cpu.Memory) error {
	if c.sr&0x2000 == 0 {
		return fmt.Errorf("m68010: privilege violation")
	}
	var frame [8]byte
	if err := c.read(m, c.a[7], frame[:], cpu.Read); err != nil {
		return err
	}
	switch format := frame[6] >> 4; format {
	case 0:
		c.a[7] += 8
	case 10:
		if !c.m020 {
			return fmt.Errorf("m68010: invalid format A")
		}
		c.a[7] += 32
	case 8:
		var tail [50]byte
		if err := c.read(m, c.a[7]+8, tail[:], cpu.Read); err != nil {
			return err
		}
		if binary.BigEndian.Uint16(tail[:])&0x8000 != 0 {
			return fmt.Errorf("m68010: software-completed bus cycle not supported")
		}
		c.a[7] += 58
	default:
		return fmt.Errorf("m68010: unsupported RTE frame format %x", format)
	}
	c.setStatus(binary.BigEndian.Uint16(frame[:]))
	c.pc = binary.BigEndian.Uint32(frame[2:])
	return nil
}
