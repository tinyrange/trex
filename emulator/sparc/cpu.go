// Package sparc implements the 32-bit SPARC integer unit used in Sun-4
// workstations. Register windows and delay slots follow the SPARC Architecture
// Manual, Version 8 (SPARC International), chapters 4–7 and appendix B.
package sparc

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"strconv"

	"github.com/tinyrange/trex/emulator/cpu"
)

const (
	windows        = 8
	supervisor     = 1 << 7
	prevSupervisor = 1 << 6
	trapsEnabled   = 1 << 5
)

type CPU struct {
	pc, npc          uint32
	psr, wim, tbr, y uint32
	globals          [8]uint32
	floating         [32]uint32
	fsr              uint32
	// Each row owns its locals and ins. A caller's outs are the next
	// callee's ins, even when SAVE wraps the current window pointer.
	window [windows][16]uint32
}

func New() *CPU                               { return &CPU{npc: 4, psr: supervisor | prevSupervisor | trapsEnabled} }
func (c *CPU) Architecture() cpu.Architecture { return cpu.Architecture{Name: "sparc", PointerSize: 4} }
func (c *CPU) PC() uint64                     { return uint64(c.pc) }
func (c *CPU) SetPC(v uint64)                 { c.pc = uint32(v); c.npc = c.pc + 4 }
func (c *CPU) Clone() cpu.Processor           { n := *c; return &n }
func (c *CPU) reg(i uint32) *uint32 {
	w := c.psr & (windows - 1)
	switch {
	case i < 8:
		return &c.globals[i]
	case i < 16:
		return &c.window[(w-1)&(windows-1)][i]
	default:
		return &c.window[w][i-16]
	}
}
func (c *CPU) write(i, v uint32) {
	if i != 0 {
		*c.reg(i) = v
	}
}
func (c *CPU) named(s string) (*uint32, error) {
	switch s {
	case "pc":
		return &c.pc, nil
	case "npc":
		return &c.npc, nil
	case "psr":
		return &c.psr, nil
	case "tbr":
		return &c.tbr, nil
	case "wim":
		return &c.wim, nil
	case "y":
		return &c.y, nil
	case "sp":
		return c.reg(14), nil
	case "fp":
		return c.reg(30), nil
	}
	if len(s) >= 2 {
		n, err := strconv.Atoi(s[1:])
		if err == nil && n >= 0 {
			if s[0] == 'r' && n < 32 {
				return c.reg(uint32(n)), nil
			}
			if n < 8 {
				for i, ch := range "goli" {
					if ch == rune(s[0]) {
						return c.reg(uint32(i*8 + n)), nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("sparc: unknown register %q", s)
}
func (c *CPU) Register(s string) (uint64, error) {
	p, err := c.named(s)
	if err != nil {
		return 0, err
	}
	return uint64(*p), nil
}
func (c *CPU) SetRegister(s string, v uint64) error {
	p, err := c.named(s)
	if err != nil {
		return err
	}
	if v > 0xffffffff || (s == "pc" || s == "npc") && v&3 != 0 || s == "psr" && v&31 >= windows {
		return fmt.Errorf("sparc: invalid %s value %#x", s, v)
	}
	if s == "pc" {
		c.SetPC(v)
	} else if p != &c.globals[0] {
		*p = uint32(v)
	}
	return nil
}
func (c *CPU) trap(tt uint32) error {
	if c.psr&trapsEnabled == 0 {
		return fmt.Errorf("sparc: trap %#x with traps disabled at %#x", tt, c.pc)
	}
	old := c.psr
	c.psr = old&^(31|trapsEnabled|prevSupervisor) | ((old - 1) & (windows - 1)) | supervisor | (old&supervisor)>>1
	c.write(17, c.pc)
	c.write(18, c.npc)
	c.tbr = c.tbr&0xfffff000 | tt<<4
	c.SetPC(uint64(c.tbr))
	return nil
}
func (c *CPU) condition(n uint32) bool {
	cc := c.psr >> 20
	nf, z, v, carry := cc&8 != 0, cc&4 != 0, cc&2 != 0, cc&1 != 0
	var take bool
	switch n & 7 {
	case 0:
		take = false
	case 1:
		take = z
	case 2:
		take = z || nf != v
	case 3:
		take = nf != v
	case 4:
		take = carry || z
	case 5:
		take = carry
	case 6:
		take = nf
	case 7:
		take = v
	}
	return take != (n&8 != 0)
}
func (c *CPU) flags(result uint32, overflow bool, carry uint32) {
	cc := result>>31<<3 | carry
	if result == 0 {
		cc |= 4
	}
	if overflow {
		cc |= 2
	}
	c.psr = c.psr&^(15<<20) | cc<<20
}

func (c *CPU) Step(m cpu.Memory) (cpu.Effect, error) {
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(c.psr&supervisor != 0)
	}
	if bus, ok := m.(interface{ InstructionBoundary() uint8 }); ok {
		level := uint32(bus.InstructionBoundary())
		if c.psr&trapsEnabled != 0 && level != 0 && (level == 15 || level > (c.psr>>8)&15) {
			return cpu.Continue, c.trap(0x10 + level)
		}
	}
	var buf [4]byte
	if err := m.ReadMemory(uint64(c.pc), buf[:], cpu.Execute); err != nil {
		if _, fault := err.(*AccessFault); fault && c.psr&trapsEnabled != 0 {
			return cpu.Continue, c.trap(1)
		}
		return cpu.Continue, err
	}
	inst := binary.BigEndian.Uint32(buf[:])
	rd, rs := inst>>25&31, inst>>14&31
	a := *c.reg(rs)
	b := *c.reg(inst & 31)
	if inst&(1<<13) != 0 {
		b = uint32(int32(inst<<19) >> 19)
	}
	pc, npc := c.npc, c.npc+4
	effect := cpu.Continue
	switch inst >> 30 {
	case 0:
		switch inst >> 22 & 7 {
		case 0: // UNIMP, also used for private services on replacement monitor pages.
			if fw, ok := m.(interface {
				MonitorCall(uint32, uint32, [6]uint32, uint32) (uint32, bool, error)
			}); ok && c.psr&supervisor != 0 {
				var args [6]uint32
				for i := range args {
					args[i] = *c.reg(8 + uint32(i))
				}
				v, done, err := fw.MonitorCall(c.pc, inst, args, *c.reg(14))
				if err != nil {
					return cpu.Continue, err
				}
				if done {
					c.write(8, v)
					break
				}
			}
			return cpu.Continue, c.trap(2)
		case 4:
			c.write(rd, inst<<10) // SETHI (including NOP)
		case 2, 6:
			cond := rd & 15
			take := c.condition(cond)
			if inst>>22&7 == 6 {
				if c.psr&(1<<12) == 0 {
					return cpu.Continue, c.trap(4)
				}
				// Bits select FCC outcomes in equal, less, greater, unordered order.
				masks := [16]byte{0, 14, 6, 10, 2, 12, 4, 8, 15, 1, 9, 5, 13, 3, 11, 7}
				take = masks[cond]&(1<<(c.fsr>>10&3)) != 0
			}
			if take {
				npc = c.pc + uint32(int32(inst<<10)>>8)
				if cond == 8 && rd&16 != 0 {
					pc, npc = npc, npc+4
				}
			} else if rd&16 != 0 {
				pc, npc = npc, npc+4
			}
		default:
			return cpu.Continue, fmt.Errorf("sparc: unsupported format-2 opcode %#08x at %#x", inst, c.pc)
		}
	case 1:
		c.write(15, c.pc)
		npc = c.pc + inst<<2
		effect = cpu.Call
	case 2:
		op := inst >> 19 & 63
		var result, carry uint32
		var overflow bool
		switch op {
		case 0, 8, 16, 24:
			if op&8 != 0 {
				carry = c.psr >> 20 & 1
			}
			result, carry = bits.Add32(a, b, carry)
			overflow = ^(a^b)&(a^result)&0x80000000 != 0
		case 4, 12, 20, 28:
			if op&8 != 0 {
				carry = c.psr >> 20 & 1
			}
			result, carry = bits.Sub32(a, b, carry)
			overflow = (a^b)&(a^result)&0x80000000 != 0
		case 1, 17:
			result = a & b
		case 2, 18:
			result = a | b
		case 3, 19:
			result = a ^ b
		case 5, 21:
			result = a &^ b
		case 6, 22:
			result = a | ^b
		case 7, 23:
			result = ^(a ^ b)
		case 0x24: // MULScc: shift the partial product through Y before the add.
			if c.y&1 == 0 {
				b = 0
			}
			c.y = c.y>>1 | a<<31
			a = a>>1 | ((c.psr>>23^c.psr>>21)&1)<<31
			result, carry = bits.Add32(a, b, 0)
			c.flags(result, ^(a^b)&(a^result)&0x80000000 != 0, carry)
		case 0x25:
			result = a << (b & 31)
		case 0x26:
			result = a >> (b & 31)
		case 0x27:
			result = uint32(int32(a) >> (b & 31))
		case 0x28, 0x29, 0x2a, 0x2b:
			if op != 0x28 && c.psr&supervisor == 0 {
				return cpu.Continue, c.trap(3)
			}
			if inst == 0x8143c000 { // STBAR: all workstation stores complete in program order.
				break
			}
			if op == 0x28 && rs != 0 {
				return cpu.Continue, c.trap(2)
			}
			result = [4]uint32{c.y, c.psr, c.wim, c.tbr}[op&3]
		case 0x30, 0x31, 0x32, 0x33:
			result = a ^ b
			if op != 0x30 && c.psr&supervisor == 0 {
				return cpu.Continue, c.trap(3)
			}
			switch op {
			case 0x30:
				if rd != 0 {
					return cpu.Continue, c.trap(2)
				}
				c.y = result
			case 0x31:
				if result&31 >= windows {
					return cpu.Continue, c.trap(2)
				}
				c.psr = result & 0x00f01fff
			case 0x32:
				c.wim = result & ((1 << windows) - 1)
			case 0x33:
				c.tbr = result & 0xfffff000
			}
			rd = 0
		case 0x34, 0x35:
			if c.psr&(1<<12) == 0 {
				return cpu.Continue, c.trap(4)
			}
			if err := c.floatOp(inst); err != nil {
				return cpu.Continue, err
			}
			rd = 0
		case 0x38: // JMPL
			npc = a + b
			if npc&3 != 0 {
				return cpu.Continue, c.trap(7)
			}
			result = c.pc
			if rd == 15 {
				effect = cpu.Call
			} else if rd == 0 && (rs == 31 || rs == 15) && b == 8 {
				effect = cpu.Return
			}
		case 0x39: // RETT, usually the delay instruction of JMP %l1
			if c.psr&supervisor == 0 {
				return cpu.Continue, c.trap(3)
			}
			if c.psr&trapsEnabled != 0 {
				return cpu.Continue, c.trap(2)
			}
			w := (c.psr + 1) & (windows - 1)
			if c.wim&(1<<w) != 0 {
				return cpu.Continue, c.trap(6)
			}
			npc = a + b
			if npc&3 != 0 {
				return cpu.Continue, c.trap(7)
			}
			c.psr = c.psr&^(31|supervisor) | trapsEnabled | (c.psr&prevSupervisor)<<1 | w
			rd = 0
		case 0x3a:
			if c.condition(rd & 15) {
				return cpu.Continue, c.trap(0x80 | ((a + b) & 127))
			}
			rd = 0
		case 0x3b:
			rd = 0 // FLUSH: no instruction cache
		case 0x3c, 0x3d:
			w := (c.psr - 1) & (windows - 1)
			if op == 0x3d {
				w = (c.psr + 1) & (windows - 1)
			}
			if c.wim&(1<<w) != 0 {
				return cpu.Continue, c.trap(5 + op - 0x3c)
			}
			c.psr = c.psr&^31 | w
			result = a + b
		default:
			return cpu.Continue, fmt.Errorf("sparc: unsupported arithmetic opcode %#08x at %#x", inst, c.pc)
		}
		if op >= 16 && op < 32 {
			c.flags(result, overflow, carry)
		}
		c.write(rd, result)
	case 3:
		if trapped, err := c.transfer(m, inst, rd, a+b); trapped || err != nil {
			if _, fault := err.(*AccessFault); fault && c.psr&trapsEnabled != 0 {
				return cpu.Continue, c.trap(9)
			}
			return cpu.Continue, err
		}
	}
	c.pc, c.npc = pc, npc
	return effect, nil
}
