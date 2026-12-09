// Package m68k implements Motorola processor instructions for native machine emulation.
package m68k

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/cpu"
)

// CPU executes Motorola 68010, 68020 and 68040 instructions.
// Privilege transitions and exception delivery require a machine environment.
type CPU struct {
	m020                    bool
	m040                    bool
	mmu                     mmu040
	fpu                     m68881State
	stopped                 bool
	cacr                    uint32
	d, a                    [8]uint32
	pc                      uint32
	sr                      uint16
	sfc, dfc, vbr, usp, ssp uint32
}

func New() *CPU      { return &CPU{sr: 0x2700} }
func New68020() *CPU { return &CPU{sr: 0x2700, m020: true} }
func New68040() *CPU {
	return &CPU{sr: 0x2700, m020: true, m040: true, fpu: m68881State{present: true}}
}
func (c *CPU) Architecture() cpu.Architecture {
	if c.m040 {
		return cpu.Architecture{Name: "m68040", PointerSize: 4}
	}
	if c.m020 {
		return cpu.Architecture{Name: "m68020", PointerSize: 4}
	}
	return cpu.Architecture{Name: "m68010", PointerSize: 4}
}
func (c *CPU) PC() uint64           { return uint64(c.pc) }
func (c *CPU) SetPC(v uint64)       { c.pc = uint32(v) }
func (c *CPU) Clone() cpu.Processor { n := *c; return &n }

func (c *CPU) reg(name string) (*uint32, error) {
	if name == "pc" {
		return &c.pc, nil
	}
	if len(name) == 2 && name[1] >= '0' && name[1] <= '7' {
		i := name[1] - '0'
		switch name[0] {
		case 'a':
			return &c.a[i], nil
		case 'd':
			return &c.d[i], nil
		}
	}
	return nil, fmt.Errorf("m68010: unknown register %q", name)
}
func (c *CPU) Register(name string) (uint64, error) {
	if name == "sr" {
		return uint64(c.sr), nil
	}
	r, err := c.reg(name)
	if err != nil {
		return 0, err
	}
	return uint64(*r), nil
}
func (c *CPU) SetRegister(name string, v uint64) error {
	if name == "sr" && v <= 0xffff {
		c.setStatus(uint16(v))
		return nil
	}
	if v > 0xffffffff || name == "sr" {
		return fmt.Errorf("m68010: register value out of range")
	}
	r, err := c.reg(name)
	if err == nil {
		*r = uint32(v)
	}
	return err
}

func (c *CPU) nz(v uint32) {
	c.sr &^= 15
	if v == 0 {
		c.sr |= 4
	}
	if int32(v) < 0 {
		c.sr |= 8
	}
}
func (c *CPU) sub(dst, src uint32, extend bool) uint32 {
	v := dst - src
	c.nz(v)
	if ((dst^src)&(dst^v))>>31 != 0 {
		c.sr |= 2
	}
	if dst < src {
		c.sr |= 1
	}
	if extend {
		c.sr = (c.sr &^ 16) | ((c.sr & 1) << 4)
	}
	return v
}
func (c *CPU) addLong(left, right uint32) uint32 {
	sum := left + right
	c.nz(sum)
	c.sr &^= 16
	if sum < left {
		c.sr |= 17
	}
	if (^(left^right)&(left^sum))>>31 != 0 {
		c.sr |= 2
	}
	return sum
}

func (c *CPU) read(m cpu.Memory, addr uint32, buf []byte, access cpu.Access) error {
	if (!c.m020 || access == cpu.Execute) && addr&1 != 0 {
		return fmt.Errorf("m68010: address error at %#x", addr)
	}
	return m.ReadMemory(uint64(addr), buf, access)
}

// condition evaluates the MC68010 condition-code field shared by conditional instructions.
func (c *CPU) condition(code uint16) bool {
	carry, overflow, zero, negative := c.sr&1 != 0, c.sr&2 != 0, c.sr&4 != 0, c.sr&8 != 0
	var result bool
	switch code >> 1 {
	case 0:
		result = true
	case 1:
		result = !carry && !zero
	case 2:
		result = !carry
	case 3:
		result = !zero
	case 4:
		result = !overflow
	case 5:
		result = !negative
	case 6:
		result = negative == overflow
	case 7:
		result = !zero && negative == overflow
	}
	return result != (code&1 != 0)
}

func (c *CPU) Step(m cpu.Memory) (cpu.Effect, error) {
	physical := m
	if c.m040 && c.mmu.active() {
		m = translated040{physical: m, cpu: c}
	}
	if board, ok := physical.(interface{ InstructionBoundary() uint8 }); ok {
		level := board.InstructionBoundary()
		if level > uint8(c.sr>>8&7) {
			c.stopped = false
			vector := 24 + uint16(level)
			if bus, ok := physical.(interface{ InterruptVector(uint8) uint16 }); ok {
				vector = bus.InterruptVector(level)
			}
			return cpu.Continue, c.shortException(m, vector, c.pc, level)
		}
	}
	if c.stopped {
		return cpu.Continue, nil
	}
	effect, err := c.step(m)
	if fault, ok := err.(*BusError); ok {
		return cpu.Continue, c.busException(m, fault)
	}
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(c.sr&0x2000 != 0)
	}
	return effect, err
}

func (c *CPU) step(m cpu.Memory) (cpu.Effect, error) {
	if bus, ok := m.(interface{ SetSupervisor(bool) }); ok {
		bus.SetSupervisor(c.sr&0x2000 != 0)
	}
	var buf [4]byte
	next := c.pc + 2
	if err := c.read(m, c.pc, buf[:2], cpu.Execute); err != nil {
		return cpu.Continue, err
	}
	op := binary.BigEndian.Uint16(buf[:2])
	dst, src := (op>>9)&7, op&7
	extension := func(n int) (uint32, error) {
		if err := c.read(m, next, buf[:n], cpu.Execute); err != nil {
			return 0, err
		}
		next += uint32(n)
		if n == 2 {
			return uint32(binary.BigEndian.Uint16(buf[:2])), nil
		}
		return binary.BigEndian.Uint32(buf[:]), nil
	}
	storeLong := func(addr, value uint32) error {
		if !c.m020 && addr&1 != 0 {
			return fmt.Errorf("m68010: address error at %#x", addr)
		}
		binary.BigEndian.PutUint32(buf[:], value)
		return m.WriteMemory(uint64(addr), buf[:])
	}
	switch {
	case (op&0xffbf == 0x003c || op&0xffbf == 0x023c || op&0xffbf == 0x0a3c): // immediate to CCR or SR
		full := op&0x40 != 0
		if full && c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
		word, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		value := uint16(word)
		switch op >> 8 {
		case 0:
			value = c.sr | value
		case 2:
			value = c.sr & value
		case 10:
			value = c.sr ^ value
		}
		if !full {
			value = c.sr&^0x1f | value&0x1f
		}
		c.setStatus(value)
	case c.m040 && op&0xffe0 == 0xf500: // PFLUSH on a core without translation caches.
		if c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
	case c.m040 && op&0xffd8 == 0xf548: // PTESTR/PTESTW
		if c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
		c.testTranslation040(m, c.a[src], op&0x20 != 0)
	case c.m040 && op&0xff00 == 0xf400 && op&0x18 != 0: // CINV/CPUSH on a cacheless core.
		if c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
	case c.m040 && (op&0xffe0 == 0xf600 || op&0xfff8 == 0xf620):
		return cpu.Continue, c.move16(m, op, &next, extension)
	case c.fpu.present && op&0xfe00 == 0xf200:
		if err := c.coprocessor(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op>>12 == 15: // absent coprocessor (line-F emulator exception)
		return cpu.Continue, c.shortException(m, 11, c.pc, 0)
	case op>>12 == 10:
		if fw, ok := m.(interface {
			FirmwareService(uint32, uint16, uint32) (uint32, bool, error)
		}); ok && c.sr&0x2000 != 0 {
			result, handled, err := fw.FirmwareService(c.pc, op, c.a[7])
			if err != nil {
				return cpu.Continue, err
			}
			if handled {
				c.d[0] = result
				break
			}
		}
		if fw, ok := m.(interface {
			FirmwareCall(uint32, uint16, uint32) (bool, error)
		}); ok && c.sr&0x2000 != 0 {
			handled, err := fw.FirmwareCall(c.pc, op, c.a[7])
			if err != nil {
				return cpu.Continue, err
			}
			if handled {
				break
			}
		}
		return cpu.Continue, c.shortException(m, 10, c.pc, 0)
	case op&0xfff0 == 0x4e40: // TRAP #n
		return cpu.Continue, c.shortException(m, 32+(op&15), next, 0)
	case op == 0x4e73: // RTE
		return cpu.Return, c.returnException(m)
	case op == 0x4e72: // STOP #SR
		if c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
		word, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		c.setStatus(uint16(word))
		c.stopped = true
	case op == 0x4e70: // RESET asserts the peripheral reset line.
		if c.sr&0x2000 == 0 {
			return cpu.Continue, c.shortException(m, 8, c.pc, 0)
		}
		c.fpu.initialized = false
		if board, ok := m.(interface{ ResetPeripherals() }); ok {
			board.ResetPeripherals()
		}
	case op == 0x4e71: // NOP
	case op&0xfff0 == 0x4e60: // MOVE An,USP or MOVE USP,An
		if c.sr&0x2000 == 0 {
			return cpu.Continue, fmt.Errorf("m68010: privilege violation")
		}
		if op&8 == 0 {
			c.usp = c.a[src]
		} else {
			c.a[src] = c.usp
		}
	case op&0xf138 == 0x0108: // MOVEP transfers across alternate byte lanes.
		displacement, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		address := c.a[src] + uint32(int16(displacement))
		size := 2
		if op&0x40 != 0 {
			size = 4
		}
		binary.BigEndian.PutUint32(buf[:], c.d[dst])
		if op&0x80 != 0 {
			for i := range size {
				if err := m.WriteMemory(uint64(address+uint32(2*i)), buf[4-size+i:5-size+i]); err != nil {
					return cpu.Continue, err
				}
			}
		} else {
			for i := range size {
				if err := c.read(m, address+uint32(2*i), buf[4-size+i:5-size+i], cpu.Read); err != nil {
					return cpu.Continue, err
				}
			}
			c.d[dst] = binary.BigEndian.Uint32(buf[:])
		}
	case c.m020 && (op == 0x0cfc || op == 0x0efc): // CAS2
		if err := c.compareAndSwapPair(m, op, extension); err != nil {
			return cpu.Continue, err
		}
	case c.m020 && op&0xf9c0 == 0x08c0 && op&0x600 != 0 && op&0x3f != 0x3c: // CAS
		if err := c.compareAndSwap(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case (op>>8 == 0 || op>>8 == 2 || op>>8 == 4 || op>>8 == 6 || op>>8 == 10) && op&0xc0 != 0xc0 && op&0x3f != 0x3c:
		size := 1 << (op >> 6 & 3)
		value, err := extension(max(size, 2))
		if err != nil {
			return cpu.Continue, err
		}
		operation := [...]aluOp{orOp, andOp, subOp, addOp, 0, xorOp}[op>>9]
		if err := c.alter(m, operation, value, op, size, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op>>12 >= 1 && op>>12 <= 3:
		if err := c.move(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case c.m020 && op&0xfff8 == 0x49c0: // EXTB.L
		c.d[src] = uint32(int8(c.d[src]))
		c.nz(c.d[src])
	case op&0xf1c0 == 0x4180 || c.m020 && op&0xf1c0 == 0x4100: // CHK
		size := 2
		if op&0x80 == 0 {
			size = 4
		}
		bound, err := c.sourceOperand(m, &c.a, op>>3&7, src, size, &next, extension)
		if err != nil {
			return cpu.Continue, err
		}
		value := c.d[dst]
		if size == 2 {
			bound, value = uint32(int16(bound)), uint32(int16(value))
		}
		if int32(value) < 0 || int32(value) > int32(bound) {
			c.sr = c.sr&^8 | uint16(value>>31)<<3
			if c.m020 {
				return cpu.Continue, c.instructionException(m, 6, next)
			}
			return cpu.Continue, c.shortException(m, 6, next, 0)
		}
	case op&0xf1c0 == 0x41c0 || op&0xffc0 == 0x4e80 || op&0xffc0 == 0x4ec0 || op&0xffc0 == 0x4840 && op&0x38 != 0:
		mode := op >> 3 & 7
		if mode != 2 && mode < 5 {
			return cpu.Continue, fmt.Errorf("m68010: invalid control addressing mode %d", mode)
		}
		target, err := c.address(m, &c.a, &next, extension, 4, mode, src, false)
		if err != nil {
			return cpu.Continue, err
		}
		switch {
		case op&0xf1c0 == 0x41c0: // LEA
			c.a[dst] = target
		case op&0xffc0 == 0x4ec0: // JMP
			next = target
		default: // JSR or PEA
			jsr := op&0xffc0 == 0x4e80
			value := target
			if jsr {
				value = next
			}
			if err := storeLong(c.a[7]-4, value); err != nil {
				return cpu.Continue, err
			}
			c.a[7] -= 4
			if jsr {
				c.pc = target
				return cpu.Call, nil
			}
		}
	case op&0xff00 == 0x0e00 && op&0xc0 != 0xc0:
		if err := c.moves(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op&0xfff8 == 0x4e50 || c.m020 && op&0xfff8 == 0x4808: // LINK An,#disp
		size := 2
		if op&0xfff8 == 0x4808 {
			size = 4
		}
		v, err := extension(size)
		if err != nil {
			return cpu.Continue, err
		}
		frame := c.a[7] - 4
		if err := storeLong(frame, c.a[src]); err != nil {
			return cpu.Continue, err
		}
		c.a[src] = frame
		if size == 2 {
			v = uint32(int16(v))
		}
		c.a[7] = frame + v
	case c.m020 && op&0xff80 == 0x4c00:
		if err := c.longMultiplyDivide(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op&0xfb80 == 0x4880 && op&0x38 != 0: // MOVEM
		mask, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		mode := (op >> 3) & 7
		load, predec, postinc := op&0x400 != 0, mode == 4, mode == 3
		if load && predec || !load && postinc {
			return cpu.Continue, fmt.Errorf("m68010: invalid MOVEM mode")
		}
		size := 2
		if op&0x40 != 0 {
			size = 4
		}
		addr := c.a[src]
		if !predec && !postinc {
			addr, err = c.address(m, &c.a, &next, extension, size, mode, src, !load)
			if err != nil {
				return cpu.Continue, err
			}
		}
		if !c.m020 && addr&1 != 0 {
			return cpu.Continue, fmt.Errorf("m68010: address error at %#x", addr)
		}
		for bit := uint32(0); bit < 16; bit++ {
			if mask&(1<<bit) == 0 {
				continue
			}
			reg := bit
			if predec {
				reg = 15 - bit
				addr -= uint32(size)
			}
			r := &c.d[reg&7]
			if reg >= 8 {
				r = &c.a[reg-8]
			}
			if load {
				if err := c.read(m, addr, buf[4-size:], cpu.Read); err != nil {
					return cpu.Continue, err
				}
				*r = binary.BigEndian.Uint32(buf[:])
				if size == 2 {
					*r = uint32(int16(*r))
				}
			} else {
				binary.BigEndian.PutUint32(buf[:], *r)
				if err := m.WriteMemory(uint64(addr), buf[4-size:]); err != nil {
					return cpu.Continue, err
				}
			}
			if !predec {
				addr += uint32(size)
			}
		}
		if predec || postinc {
			c.a[src] = addr
		}
	case op&0xfff8 == 0x4840: // SWAP Dn
		v := c.d[src]
		c.d[src] = v<<16 | v>>16
		c.nz(c.d[src])
	case op>>12 == 5 && op&0xc0 != 0xc0: // ADDQ/SUBQ
		size := 1 << (op >> 6 & 3)
		count := uint32(dst)
		if count == 0 {
			count = 8
		}
		opKind := addOp
		if op&0x100 != 0 {
			opKind = subOp
		}
		if (op>>3)&7 == 1 && size != 1 {
			if opKind == addOp {
				c.a[src] += count
			} else {
				c.a[src] -= count
			}
		} else if err := c.alter(m, opKind, count, op, size, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case (op&0xff00 == 0x4a00 || op&0xff00 == 0x4200 || op&0xff00 == 0x0c00) && op&0xc0 != 0xc0: // TST, CLR, CMPI
		size := 1 << ((op >> 6) & 3)
		shift := uint(8 * (4 - size))
		clear, compare := op>>8 == 0x42, op>>8 == 0x0c
		var imm uint32
		if compare {
			v, err := extension(max(size, 2))
			if err != nil {
				return cpu.Continue, err
			}
			imm = v
		}
		value := c.d[src]
		mode := (op >> 3) & 7
		if mode == 1 && c.m020 && op>>8 == 0x4a && size != 1 {
			value = c.a[src]
		} else if mode == 0 {
			if clear {
				c.d[src] &^= uint32(0xffffffff) >> shift
			}
		} else {
			addresses := c.a
			addr, err := c.address(m, &addresses, &next, extension, size, mode, src, true)
			if err != nil {
				return cpu.Continue, err
			}
			if !c.m020 && size > 1 && addr&1 != 0 {
				return cpu.Continue, fmt.Errorf("m68010: address error at %#x", addr)
			}
			var data [4]byte
			if clear {
				err = m.WriteMemory(uint64(addr), data[4-size:])
			} else {
				err = m.ReadMemory(uint64(addr), data[4-size:], cpu.Read)
			}
			if err != nil {
				return cpu.Continue, err
			}
			value = binary.BigEndian.Uint32(data[:])
			c.a = addresses
		}
		switch {
		case clear:
			c.nz(0)
		case compare:
			c.sub(value<<shift, imm<<shift, false)
		default:
			c.nz(value << shift)
		}
	case op&0xf1f8 == 0xc140: // EXG Dx,Dy
		c.d[dst], c.d[src] = c.d[src], c.d[dst]
	case op&0xf1f8 == 0xc148: // EXG Ax,Ay
		c.a[dst], c.a[src] = c.a[src], c.a[dst]
	case op&0xf1f8 == 0xc188: // EXG Dx,Ay
		c.d[dst], c.a[src] = c.a[src], c.d[dst]
	case op&0xf1f0 == 0xc100 || op&0xf1f0 == 0x8100: // ABCD/SBCD
		if err := c.decimalExtend(m, op, dst, src, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op&0xf138 == 0xb108 && op&0xc0 != 0xc0: // CMPM (Am)+,(An)+
		size := 1 << (op >> 6 & 3)
		addresses := c.a
		right, err := c.sourceOperand(m, &addresses, 3, src, size, &next, extension)
		if err != nil {
			return cpu.Continue, err
		}
		left, err := c.sourceOperand(m, &addresses, 3, dst, size, &next, extension)
		if err != nil {
			return cpu.Continue, err
		}
		shift := uint(8 * (4 - size))
		c.sub(left<<shift, right<<shift, false)
		c.a = addresses
	case (op&0xf138 == 0xd100 || op&0xf138 == 0x9100) && op&0xc0 != 0xc0: // ADDX/SUBX Dn,Dn
		c.extendRegister(op)
	case (op>>12 == 8 || op>>12 == 9 || op>>12 == 11 || op>>12 == 12 || op>>12 == 13) &&
		((op>>6)&7 < 3 || // EA to register
			op&0xc0 != 0xc0 && op&0x100 != 0 && ((op>>3)&7 >= 2 || op>>12 == 11 && (op>>3)&7 == 0) || // register to EA
			op&0xc0 == 0xc0 && (op>>12 == 9 || op>>12 == 11 || op>>12 == 13)): // address arithmetic
		if err := c.binaryALU(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case (op>>12 == 8 || op>>12 == 12) && op&0xc0 == 0xc0 && op&0x38 != 8:
		value, err := c.sourceOperand(m, &c.a, (op>>3)&7, src, 2, &next, extension)
		if err != nil {
			return cpu.Continue, err
		}
		signed := op&0x100 != 0
		if op>>12 == 12 {
			if signed {
				c.d[dst] = uint32(int32(int16(c.d[dst])) * int32(int16(value)))
			} else {
				c.d[dst] = uint32(uint16(c.d[dst])) * uint32(uint16(value))
			}
			c.nz(c.d[dst])
		} else {
			dividend, divisor := int64(c.d[dst]), int64(uint16(value))
			lo, hi := int64(0), int64(65535)
			if signed {
				dividend, divisor = int64(int32(c.d[dst])), int64(int16(value))
				lo, hi = -32768, 32767
			}
			if divisor == 0 {
				return cpu.Continue, c.shortException(m, 5, next, 0)
			}
			q := dividend / divisor
			if q < lo || q > hi {
				c.sr = c.sr&^1 | 2
			} else {
				c.d[dst] = uint32(dividend%divisor)<<16 | uint32(uint16(q))
				c.nz(uint32(q) << 16)
			}
		}
	case op == 0x4e7a || op == 0x4e7b: // MOVEC between a general and control register
		if c.sr&0x2000 == 0 {
			return cpu.Continue, fmt.Errorf("m68010: privilege violation")
		}
		v, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		var control *uint32
		mask := uint32(0xffffffff)
		switch v & 0xfff {
		case 0:
			control = &c.sfc
			mask = 7
		case 1:
			control = &c.dfc
			mask = 7
		case 2:
			if !c.m020 {
				return cpu.Continue, fmt.Errorf("m68010: no cache control register")
			}
			control = &c.cacr
			mask = 3 // enable and freeze persist; clear commands self-clear
			if c.m040 {
				mask = 0x80008000
			}
		case 0x800:
			control = &c.usp
		case 0x801:
			control = &c.vbr
		default:
			if c.m040 {
				control, mask = c.mmu.control(v & 0xfff)
			}
			if control == nil {
				return cpu.Continue, fmt.Errorf("%s: unsupported control register %#x", c.Architecture().Name, v&0xfff)
			}
		}
		index := (v >> 12) & 7
		general := &c.d[index]
		if v&0x8000 != 0 {
			general = &c.a[index]
		}
		if op == 0x4e7b {
			*control = *general & mask
		} else {
			*general = *control
		}
	case op&0xf9c0 == 0x40c0: // MOVE from/to SR or CCR
		if err := c.moveStatus(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op>>12 == 6: // BRA, BSR, Bcc
		base := next
		disp := int32(int8(op))
		if c.m020 && byte(op) == 0xff {
			v, err := extension(4)
			if err != nil {
				return cpu.Continue, err
			}
			disp = int32(v)
		} else if byte(op) == 0 {
			v, err := extension(2)
			if err != nil {
				return cpu.Continue, err
			}
			disp = int32(int16(v))
		}
		if op>>8 == 0x61 {
			if err := storeLong(c.a[7]-4, next); err != nil {
				return cpu.Continue, err
			}
			c.a[7] -= 4
			c.pc = base + uint32(disp)
			return cpu.Call, nil
		}
		if c.condition((op >> 8) & 15) {
			next = base + uint32(disp)
		}
	case op&0xf100 == 0x7000: // MOVEQ
		c.d[dst] = uint32(int8(op))
		c.nz(c.d[dst])
	case op&0xfff8 == 0x4880: // EXT.W
		value := uint16(int16(int8(c.d[src])))
		c.d[src] = (c.d[src] & 0xffff0000) | uint32(value)
		c.nz(uint32(value) << 16)
	case op&0xfff8 == 0x48c0: // EXT.L
		c.d[src] = uint32(int16(c.d[src]))
		c.nz(c.d[src])
	case op == 0x4e74: // RTD #displacement
		displacement, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		if err := c.read(m, c.a[7], buf[:], cpu.Read); err != nil {
			return cpu.Continue, err
		}
		c.a[7] += 4 + uint32(int16(displacement))
		c.pc = binary.BigEndian.Uint32(buf[:])
		return cpu.Return, nil
	case op == 0x4e77: // RTR restores CCR and PC without changing privilege.
		var frame [6]byte
		if err := c.read(m, c.a[7], frame[:], cpu.Read); err != nil {
			return cpu.Continue, err
		}
		c.a[7] += 6
		c.sr = c.sr&^0x1f | binary.BigEndian.Uint16(frame[:])&0x1f
		c.pc = binary.BigEndian.Uint32(frame[2:])
		return cpu.Return, nil
	case op == 0x4e75 || op&0xfff8 == 0x4e58: // RTS, UNLK
		addr := c.a[7]
		if op != 0x4e75 {
			addr = c.a[src]
		}
		if err := c.read(m, addr, buf[:], cpu.Read); err != nil {
			return cpu.Continue, err
		}
		value := binary.BigEndian.Uint32(buf[:])
		c.a[7] = addr + 4
		if op == 0x4e75 {
			c.pc = value
			return cpu.Return, nil
		}
		c.a[src] = value
	case op&0xff00 == 0x0800 || op&0xf100 == 0x0100 && (op>>3)&7 != 1: // BTST, BCHG, BCLR, BSET
		bit := c.d[dst]
		if op&0x100 == 0 {
			v, err := extension(2)
			if err != nil {
				return cpu.Continue, err
			}
			bit = v
		}
		if err := c.bitOperation(m, op, bit, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case c.m020 && op&0xf8c0 == 0xe8c0:
		if err := c.bitField(m, op, &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op>>12 == 14 && op&0xc0 != 0xc0:
		c.shiftRegister(op)
	case (op>>8 == 0x44 || op>>8 == 0x46) && op&0xc0 != 0xc0: // NEG, NOT
		operation := negOp
		if op>>8 == 0x46 {
			operation = notOp
		}
		if err := c.alter(m, operation, 0, op, 1<<(op>>6&3), &next, extension); err != nil {
			return cpu.Continue, err
		}
	case op&0xf0c0 == 0x50c0 && (op>>3)&7 != 1: // Scc
		value := byte(0)
		if c.condition((op >> 8) & 15) {
			value = 0xff
		}
		mode := (op >> 3) & 7
		if mode == 0 {
			c.d[src] = c.d[src]&^0xff | uint32(value)
		} else {
			addresses := c.a
			addr, err := c.address(m, &addresses, &next, extension, 1, mode, src, true)
			if err != nil {
				return cpu.Continue, err
			}
			if err := m.WriteMemory(uint64(addr), []byte{value}); err != nil {
				return cpu.Continue, err
			}
			c.a = addresses
		}
	case op&0xf0f8 == 0x50c8: // DBcc Dn,d16
		base := next
		v, err := extension(2)
		if err != nil {
			return cpu.Continue, err
		}
		if c.condition((op >> 8) & 15) {
			break
		}
		lo := uint16(c.d[src]) - 1
		c.d[src] = c.d[src]&0xffff0000 | uint32(lo)
		if lo != 0xffff {
			next = base + uint32(int16(v))
		}
	default:
		return cpu.Continue, fmt.Errorf("%s: unsupported opcode %#04x at %#x", c.Architecture().Name, op, c.pc)
	}
	c.pc = next
	return cpu.Continue, nil
}
