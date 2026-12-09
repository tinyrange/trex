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
	Translation       bool
	Size              int
	Output            uint16
}

func (e *BusError) Error() string {
	return fmt.Sprintf("m68010: bus error at %#x FC %d", e.Address, e.FunctionCode)
}

// busException stacks the processor's bus fault frame and dispatches vector 2.
// The emulator has no instruction prefetch queue. The saved PC identifies
// the instruction at which execution can restart.
func (c *CPU) busException(m cpu.Memory, fault *BusError) error {
	if c.m040 {
		return c.accessError040(m, fault)
	}
	if c.m020 {
		var storage [92]byte
		frame := storage[:32]
		format := uint16(0xa008)
		// A data access faults in the middle of an instruction. The 68020
		// saves the long format B frame in that case (MC68020UM table 6-5).
		if !fault.Instruction {
			frame = storage[:]
			format = 0xb008
		}
		binary.BigEndian.PutUint16(frame[:], c.sr)
		binary.BigEndian.PutUint32(frame[2:], c.pc)
		binary.BigEndian.PutUint16(frame[6:], format)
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
		sp := c.a[7] - uint32(len(frame))
		if err := m.WriteMemory(uint64(sp), frame); err != nil {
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

// accessError040 stacks the format-7 access-error frame. Writes made by this
// core complete on the physical bus, so there are no deferred cache writes.
func (c *CPU) accessError040(m cpu.Memory, fault *BusError) error {
	var frame [60]byte
	be := binary.BigEndian
	be.PutUint16(frame[:], c.sr)
	be.PutUint32(frame[2:], c.pc)
	be.PutUint16(frame[6:], 0x7008)
	be.PutUint32(frame[8:], fault.Address)
	ssw := uint16(fault.FunctionCode) & 7
	if fault.Read {
		ssw |= 0x0100
	}
	if fault.Translation {
		ssw |= 0x0400
	}
	switch fault.Size {
	case 1:
		ssw |= 0x0020
	case 2:
		ssw |= 0x0040
	case 16:
		ssw |= 0x0060
	}
	be.PutUint16(frame[12:], ssw)
	be.PutUint32(frame[20:], fault.Address)
	c.setStatus(c.sr&^0xc000 | 0x2000)
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(true)
	}
	sp := c.a[7] - uint32(len(frame))
	if err := m.WriteMemory(uint64(sp), frame[:]); err != nil {
		return fmt.Errorf("m68040: double fault stacking %v: %w", fault, err)
	}
	c.a[7] = sp
	if err := c.read(m, c.vbr+8, frame[:4], cpu.Read); err != nil {
		return fmt.Errorf("m68040: access error vector fetch: %w", err)
	}
	c.pc = be.Uint32(frame[:4])
	return nil
}

// shortException delivers a format-zero exception, switching to the supervisor
// stack before the frame write. Autovectored interrupts use vectors 25..31.
func (c *CPU) shortException(m cpu.Memory, vector uint16, pc uint32, level uint8) error {
	var frame [8]byte
	return c.stackException(m, frame[:], vector, pc, 0, level)
}

func (c *CPU) instructionException(m cpu.Memory, vector uint16, next uint32) error {
	var frame [12]byte
	binary.BigEndian.PutUint32(frame[8:], c.pc)
	return c.stackException(m, frame[:], vector, next, 0x2000, 0)
}

func (c *CPU) stackException(m cpu.Memory, frame []byte, vector uint16, pc uint32, format uint16, level uint8) error {
	binary.BigEndian.PutUint16(frame, c.sr)
	binary.BigEndian.PutUint32(frame[2:], pc)
	binary.BigEndian.PutUint16(frame[6:], format|vector*4)
	status := c.sr&^0x8000 | 0x2000
	if level != 0 {
		status = status&^0x0700 | uint16(level)<<8
	}
	c.setStatus(status)
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(true)
	}
	sp := c.a[7] - uint32(len(frame))
	if err := m.WriteMemory(uint64(sp), frame); err != nil {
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
	case 2:
		if !c.m020 {
			return fmt.Errorf("m68010: invalid format-2 frame")
		}
		c.a[7] += 12
	case 7:
		if !c.m040 {
			return fmt.Errorf("%s: invalid format-7 frame", c.Architecture().Name)
		}
		var tail [52]byte
		if err := c.read(m, c.a[7]+8, tail[:], cpu.Read); err != nil {
			return err
		}
		if tail[7]&0x80 != 0 || tail[9]&0x80 != 0 || tail[11]&0x80 != 0 {
			return fmt.Errorf("m68040: pending writes in access-error frame")
		}
		c.a[7] += 60
	case 10, 11:
		if !c.m020 {
			return fmt.Errorf("m68010: invalid format %X", format)
		}
		if format == 10 {
			c.a[7] += 32
		} else {
			c.a[7] += 92
		}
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
