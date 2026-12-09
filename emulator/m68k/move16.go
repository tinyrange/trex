package m68k

import "github.com/tinyrange/trex/emulator/cpu"

func (c *CPU) move16(m cpu.Memory, opcode uint16, next *uint32, extension func(int) (uint32, error)) error {
	first := opcode & 7
	second := first
	source := c.a[first]
	destination := uint32(0)
	incrementSecond := false
	switch {
	case opcode&0xfff8 == 0xf620:
		word, err := extension(2)
		if err != nil {
			return err
		}
		if word&0x8fff != 0x8000 {
			return c.shortException(m, 11, c.pc, 0)
		}
		second = uint16(word>>12) & 7
		destination = c.a[second]
		incrementSecond = first != second
	default:
		var err error
		destination, err = extension(4)
		if err != nil {
			return err
		}
		if opcode&8 != 0 {
			source, destination = destination, source
		}
	}

	var line [16]byte
	if err := c.read(m, source&^15, line[:], cpu.Read); err != nil {
		return err
	}
	if err := m.WriteMemory(uint64(destination&^15), line[:]); err != nil {
		return err
	}
	if opcode&0x10 == 0 {
		c.a[first] += 16
	}
	if incrementSecond {
		c.a[second] += 16
	}
	c.pc = *next
	return nil
}
