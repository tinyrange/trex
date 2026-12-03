package sparc

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

// AccessFault reports a synchronous hardware fault eligible for a SPARC
// instruction or data access trap. Implementation errors remain visible.
type AccessFault struct {
	Address uint32
	Status  byte
}

func (f *AccessFault) Error() string {
	return fmt.Sprintf("SPARC access fault at %#x, status %#x", f.Address, f.Status)
}

// ASIMemory handles alternate-space instructions used by workstation MMUs.
type ASIMemory interface {
	ReadASI(space byte, address uint32, p []byte) error
	WriteASI(space byte, address uint32, p []byte) error
}

func (c *CPU) transfer(m cpu.Memory, inst, rd, addr uint32) (bool, error) {
	op := inst >> 19 & 63
	alt := op&16 != 0
	if op >= 32 && op < 48 {
		if c.psr&(1<<12) == 0 {
			return true, c.trap(4)
		}
		n := 4
		switch op {
		case 32, 33, 36, 37:
		case 35, 39:
			if rd&1 != 0 {
				return true, c.trap(2)
			}
			n = 8
		default:
			return false, fmt.Errorf("sparc: unsupported floating-point memory opcode %#08x", inst)
		}
		if addr&uint32(n-1) != 0 {
			return true, c.trap(7)
		}
		var raw [8]byte
		if op&4 != 0 {
			value := c.floating[rd]
			if op == 37 {
				value = c.fsr
			}
			binary.BigEndian.PutUint32(raw[:], value)
			if n == 8 {
				binary.BigEndian.PutUint32(raw[4:], c.floating[rd+1])
			}
			return false, m.WriteMemory(uint64(addr), raw[:n])
		}
		if err := m.ReadMemory(uint64(addr), raw[:n], cpu.Read); err != nil {
			return false, err
		}
		value := binary.BigEndian.Uint32(raw[:])
		if op == 33 {
			c.fsr = value & 0xcfc00fff
		} else {
			c.floating[rd] = value
		}
		if n == 8 {
			c.floating[rd+1] = binary.BigEndian.Uint32(raw[4:])
		}
		return false, nil
	}
	if op >= 48 {
		return false, fmt.Errorf("sparc: unsupported coprocessor load/store %#08x at %#x", inst, c.pc)
	}
	var asi ASIMemory
	if alt {
		if c.psr&supervisor == 0 {
			return true, c.trap(3)
		}
		if inst&(1<<13) != 0 {
			return true, c.trap(2)
		}
		var ok bool
		asi, ok = m.(ASIMemory)
		if !ok {
			return false, fmt.Errorf("sparc: no alternate address space %#x", byte(inst>>5))
		}
	}
	op &= 15
	size := [16]int{4, 1, 2, 8, 4, 1, 2, 8, 0, 1, 2, 0, 0, 1, 0, 4}[op]
	if size == 0 {
		return true, c.trap(2)
	}
	if addr&uint32(size-1) != 0 {
		return true, c.trap(7)
	}
	if size == 8 && rd&1 != 0 {
		return true, c.trap(2)
	}
	var raw [8]byte
	p := raw[:size]
	read := func() error {
		if alt {
			return asi.ReadASI(byte(inst>>5), addr, p)
		}
		return m.ReadMemory(uint64(addr), p, cpu.Read)
	}
	write := func() error {
		if alt {
			return asi.WriteASI(byte(inst>>5), addr, p)
		}
		return m.WriteMemory(uint64(addr), p)
	}
	be := binary.BigEndian
	if op >= 4 && op <= 7 {
		v := *c.reg(rd)
		switch size {
		case 1:
			p[0] = byte(v)
		case 2:
			be.PutUint16(p, uint16(v))
		case 4:
			be.PutUint32(p, v)
		case 8:
			be.PutUint32(p, v)
			be.PutUint32(p[4:], *c.reg(rd + 1))
		}
		return false, write()
	}
	if err := read(); err != nil {
		return false, err
	}
	var v uint32
	switch size {
	case 1:
		v = uint32(p[0])
	case 2:
		v = uint32(be.Uint16(p))
	default:
		v = be.Uint32(p)
	}
	switch op {
	case 3:
		c.write(rd+1, be.Uint32(p[4:]))
	case 9:
		v = uint32(int8(v))
	case 10:
		v = uint32(int16(v))
	case 13, 15:
		if op == 13 {
			p[0] = 0xff
		} else {
			be.PutUint32(p, *c.reg(rd))
		}
		if err := write(); err != nil {
			return false, err
		}
	}
	c.write(rd, v)
	return false, nil
}
