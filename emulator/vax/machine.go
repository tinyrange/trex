// Package vax emulates the VAX-11/780 bootstrap, CPU and RP06 system disk.
package vax

import (
	"encoding/binary"
	"fmt"
	"io"

	"math/bits"
	"renvo.dev/device/terminal"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/storage"
)

const (
	sp = 14
	pc = 15
)

var le = binary.LittleEndian

type Machine struct {
	uba                                          *unibus
	screen                                       *terminal.Terminal
	RAM                                          []byte
	R                                            [16]uint32
	N, Z, V, C                                   bool
	psw                                          uint16
	ipl                                          uint32
	mode, previous                               uint32
	interruptStack                               bool
	stacks                                       [5]uint32
	serial                                       *channel.Memory
	Console                                      *channel.Memory
	mba                                          *massbus
	SCBB                                         uint32
	pageTables                                   [6]uint32
	mapped                                       bool
	sbiFault                                     uint32
	sbiMaintenance, sbiComparator, sbiTimeout    uint32
	todBase                                      uint32
	mcrError                                     [2][2]uint32
	pcbb, ast                                    uint32
	timer                                        intervalTimer
	timerDelivered                               bool
	sisr                                         uint32
	sbiError                                     uint32
	consoleReply                                 uint32
	rxNext                                       uint64
	rxEnable, txEnable, rxDelivered, txDelivered bool
	Instructions                                 uint64
}

// Boot loads the contiguous VAX secondary bootstrap described by block zero.
// The load offset is relative to physical base zero for this entry point.
func Boot(disc storage.Reader, memory int) (*Machine, error) {
	var block [512]byte
	if err := readFullAt(disc, block[:], 0); err != nil {
		return nil, err
	}
	off := int(block[2]) * 2
	if block[3] != 1 || off < 8 || off+24 > len(block) {
		return nil, fmt.Errorf("invalid VAX boot descriptor offset")
	}
	b := block[off:]
	if b[0] != 0x18 || b[1] != 0 || b[0]+b[1]+b[2]+b[3] != 255 || b[4] != 0 {
		return nil, fmt.Errorf("invalid VAX bootstrap identifier")
	}
	blocks, load, entry := le.Uint32(b[8:]), le.Uint32(b[12:]), le.Uint32(b[16:])
	length := uint64(blocks) * 512
	if le.Uint32(b[20:]) != blocks+load+entry || uint64(load)+length > uint64(memory) || uint64(entry) >= length {
		return nil, fmt.Errorf("invalid VAX bootstrap size, entry or checksum")
	}
	lbn := uint32(le.Uint16(block[4:]))<<16 | uint32(le.Uint16(block[6:]))
	m, err := newMachine(disc, memory)
	if err != nil {
		return nil, err
	}
	if err := readFullAt(disc, m.RAM[load:uint64(load)+length], int64(lbn)*512); err != nil {
		return nil, err
	}
	m.R[sp] = load // Initial stack below the bootstrap image.
	m.R[pc] = load + entry
	return m, nil
}

// BootVMB uses the VAX-11/780 console's VMB.EXE handoff for a MASSBUS
// system disk. The native CPU executes the distribution's bootstrap.
func BootVMB(disc, vmb storage.Reader, memory int, flags uint32) (*Machine, error) {
	const load = 0x200
	if vmb.Size() < 512 || vmb.Size() > 256<<10 {
		return nil, fmt.Errorf("invalid VMB image size")
	}
	m, err := newMachine(disc, memory)
	if err != nil {
		return nil, err
	}
	if err := readFullAt(vmb, m.RAM[load:int64(load)+vmb.Size()], 0); err != nil {
		return nil, err
	}
	m.R[5] = flags
	m.R[sp] = load
	m.R[pc] = load
	return m, nil
}

func newMachine(disc storage.Reader, memory int) (*Machine, error) {
	if memory < 2<<20 || memory > 32<<20 || memory%(2<<20) != 0 {
		return nil, fmt.Errorf("VAX RAM size must be 2..32 MiB in 2 MiB increments")
	}
	serial, console, err := channel.NewMemoryPair(64 << 10)
	if err != nil {
		return nil, err
	}
	m := &Machine{screen: terminal.New(80, 24, 0), RAM: make([]byte, memory), serial: serial, Console: console, todBase: 0x10000000, ipl: 31, interruptStack: true, mba: &massbus{media: disc}}
	m.R[1] = 8 // First MASSBUS adapter nexus slot, unit zero.
	return m, nil
}
func readFullAt(r storage.Reader, b []byte, off int64) error {
	if off > r.Size() || int64(len(b)) > r.Size()-off {
		return io.ErrUnexpectedEOF
	}
	n, err := r.ReadAt(b, off)
	if n != len(b) {
		if err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}
	if err == io.EOF {
		return nil
	}
	return err
}

// A fault abandons operand evaluation, including addressing-mode side effects.
type fault string

func stop(format string, args ...any) { panic(fault(fmt.Sprintf(format, args...))) }

func (m *Machine) mem(a uint32, w int) []byte {
	if uint64(a)+uint64(w) > uint64(len(m.RAM)) {
		stop("physical access at %#x (%d bytes)", a, w)
	}
	return m.RAM[int(a) : int(a)+w]
}

func (m *Machine) read(a uint32, w int) uint32 {
	if m.mapped && int(a&511)+w > 512 {
		var val uint32
		for i := 0; i < w; i++ {
			val |= m.read(a+uint32(i), 1) << uint(8*i)
		}
		return val
	}
	a = m.physical(a, false)
	if m.uba != nil && a >= unibusBase && a < unibusBase+0x40000 {
		return m.uba.io(a, w, false, 0)
	}
	if a >= nexusBase && a < nexusBase+16*8192 {
		return m.readNexus(a, w)
	}
	b := m.mem(a, w)
	switch w {
	case 1:
		return uint32(b[0])
	case 2:
		return uint32(le.Uint16(b))
	default:
		return le.Uint32(b)
	}
}
func (m *Machine) fetch(w int) uint32 { v := m.read(m.R[pc], w); m.R[pc] += uint32(w); return v }

type operand struct {
	kind byte
	v    uint32
}

func (m *Machine) operand(w int) operand {
	spec := m.fetch(1)
	mode, r := spec>>4, spec&15
	switch mode {
	case 0, 1, 2, 3:
		return operand{'i', spec}
	case 4:
		if r == pc {
			stop("PC index")
		}
		idx := m.R[r]
		if m.read(m.R[pc], 1)>>4 == 4 {
			stop("nested index")
		}
		base := m.operand(w)
		if base.kind != 'm' {
			stop("invalid index base")
		}
		return operand{'m', base.v + idx*uint32(w)}
	case 5:
		return operand{'r', r}
	case 6:
		return operand{'m', m.R[r]}
	case 7, 8:
		delta := uint32(w)
		if mode == 7 {
			m.R[r] -= delta
		}
		a := m.R[r]
		if mode == 8 {
			m.R[r] += delta
		}
		return operand{'m', a}
	case 9:
		a := m.R[r]
		m.R[r] += 4
		return operand{'m', m.read(a, 4)}
	default:
		size := 1 << ((mode - 10) / 2)
		d := signed(m.fetch(int(size)), int(size))
		a := m.R[r] + uint32(d)
		if mode&1 != 0 {
			a = m.read(a, 4)
		}
		return operand{'m', a}
	}
}
func signed(v uint32, w int) int32 { return int32(v<<uint(32-8*w)) >> uint(32-8*w) }
func mask(w int) uint32            { return ^uint32(0) >> uint(32-8*w) }
func (m *Machine) value(o operand, w int) uint32 {
	switch o.kind {
	case 'r':
		return m.R[o.v] & mask(w)
	case 'i':
		return o.v
	default:
		return m.read(o.v, w)
	}
}
func (m *Machine) src(w int) uint32 { return m.value(m.operand(w), w) }
func (m *Machine) checkDest(o operand, w int) {
	if o.kind == 'm' {
		addr := m.physical(o.v, true)
		if m.uba != nil && (addr >= ubaBase && addr < ubaBase+8192 || addr >= unibusBase && addr < unibusBase+0x40000) {
			return
		}
		if addr >= mbaBase && addr < mbaBase+8192 && w == 4 && addr%4 == 0 {
			return
		}
		m.spans(o.v, w, true)
	} else if o.kind != 'r' {
		stop("invalid destination")
	}
}
func (m *Machine) put(o operand, w int, v uint32) {
	switch o.kind {
	case 'r':
		m.R[o.v] = m.R[o.v]&^mask(w) | v&mask(w)
	case 'm':
		if m.mapped && int(o.v&511)+w > 512 {
			var data [4]byte
			le.PutUint32(data[:], v)
			m.storeBytes(o.v, data[:w])
			return
		}
		o.v = m.physical(o.v, true)
		if m.uba != nil {
			if o.v >= ubaBase && o.v < ubaBase+8192 {
				m.uba.reg(o.v, true, v)
				return
			}
			if o.v >= unibusBase && o.v < unibusBase+0x40000 {
				m.uba.io(o.v, w, true, v)
				return
			}
		}
		if o.v >= nexusBase+8192 && o.v < nexusBase+3*8192 && w == 4 {
			reg := o.v & 8191
			if reg == 8 || reg == 12 && len(m.RAM) > 8<<20 {
				m.mcrError[(o.v-nexusBase)/8192-1][(reg-8)/4] = v & 0x40000000
				return
			}
		}
		if o.v >= mbaBase && o.v < mbaBase+8192 {
			if w != 4 || o.v%4 != 0 {
				stop("unaligned MASSBUS write %#x width %d", o.v, w)
			}
			m.mba.write(m, o.v-mbaBase, v)
			return
		}
		b := m.mem(o.v, w)
		switch w {
		case 1:
			b[0] = byte(v)
		case 2:
			le.PutUint16(b, uint16(v))
		case 4:
			le.PutUint32(b, v)
		}
	default:
		stop("literal destination")
	}
}
func (m *Machine) addr(w int) uint32 {
	o := m.operand(w)
	if o.kind != 'm' {
		stop("address operand required")
	}
	return o.v
}
func (m *Machine) nz(v uint32, w int) { m.N = signed(v, w) < 0; m.Z = v&mask(w) == 0; m.V = false }
func (m *Machine) push(v uint32)      { m.R[sp] -= 4; m.put(operand{'m', m.R[sp]}, 4, v) }

// Step commits one instruction or returns the fault at its original PC.
func (m *Machine) Step() (err error) {
	before := *m
	defer func() {
		if p := recover(); p != nil {
			if f, ok := p.(pageFault); ok {
				*m = before
				err = m.dispatchPageFault(f)
				if err != nil {
					*m = before
				}
				return
			}
			if t, ok := p.(busTimeout); ok {
				*m = before
				err = m.machineCheck(uint32(t))
				return
			}
			f, ok := p.(fault)
			if !ok {
				panic(p)
			}
			*m = before
			err = fmt.Errorf("PC %#08x: %s", m.R[pc], f)
		}
	}()
	if m.pendingInterrupt() {
		return nil
	}
	op := m.fetch(1)
	switch {
	case m.mode != 0 && (op == 0 || op == 6 || op == 7 || op == 0xda || op == 0xdb),
		op == 0xff: // Privileged or reserved-to-DIGITAL instruction, including BUGW and BUGL.
		m.R[pc]--
		m.vector(0x10, m.ipl, false)
	case op == 1: // NOP
	case op == 0:
		stop("HALT")
	case op == 0x17 || op == 0x16: // JMP, JSB
		a := m.addr(1)
		if op == 0x16 {
			m.push(m.R[pc])
		}
		m.R[pc] = a
	case op == 2:
		m.rei()
	case op == 6 || op == 7:
		m.context(op == 6)
	case op == 5:
		m.R[pc] = m.read(m.R[sp], 4)
		m.R[sp] += 4
	case op == 0x30 || op == 0x31:
		d := signed(m.fetch(2), 2)
		if op == 0x30 {
			m.push(m.R[pc])
		}
		m.R[pc] += uint32(d)
	case op >= 0x10 && op <= 0x15 || op >= 0x18 && op <= 0x1f:
		d := signed(m.fetch(1), 1)
		branches := [16]bool{true, true, !m.Z, m.Z, !m.N && !m.Z, m.N || m.Z, false, false, !m.N, m.N, !m.C && !m.Z, m.C || m.Z, !m.V, m.V, !m.C, m.C}
		if op == 0x10 {
			m.push(m.R[pc])
		}
		if branches[op-0x10] {
			m.R[pc] += uint32(d)
		}
	case op == 0x32 || op == 0x33 || op == 0x98 || op == 0x99 || op == 0xf6 || op == 0xf7:
		srcw, dstw := 2, 4
		switch op {
		case 0x33:
			dstw = 1
		case 0x98:
			srcw = 1
		case 0x99:
			srcw, dstw = 1, 2
		case 0xf6:
			srcw, dstw = 4, 1
		case 0xf7:
			srcw, dstw = 4, 2
		}
		v := uint32(signed(m.src(srcw), srcw))
		m.put(m.operand(dstw), dstw, v)
		m.nz(v, dstw)
		m.V = signed(v, dstw) != int32(v)
		m.C = false
	case op == 0x9c: // ROTL
		count := int(m.src(1))
		v := bits.RotateLeft32(m.src(4), count)
		m.put(m.operand(4), 4, v)
		m.nz(v, 4)
	case op == 0xf1 || op == 0x3d || op == 0x9d:
		w := 4
		if op == 0x3d {
			w = 2
		}
		if op == 0x9d {
			w = 1
		}
		limit, step := m.src(w), m.src(w)
		dst := m.operand(w)
		a := m.value(dst, w)
		d := signed(m.fetch(2), 2)
		v := (a + step) & mask(w)
		m.put(dst, w, v)
		m.nz(v, w)
		m.V = (^(a ^ step) & (a ^ v) & (1 << uint(8*w-1))) != 0
		if signed(step, w) >= 0 && signed(v, w) <= signed(limit, w) || signed(step, w) < 0 && signed(v, w) >= signed(limit, w) {
			m.R[pc] += uint32(d)
		}
	case op == 0xf2 || op == 0xf3: // AOBLSS/AOBLEQ
		limit := m.src(4)
		dst := m.operand(4)
		a := m.value(dst, 4)
		v := a + 1
		disp := signed(m.fetch(1), 1)
		m.put(dst, 4, v)
		m.nz(v, 4)
		m.V = a == 0x7fffffff
		if int32(v) < int32(limit) || op == 0xf3 && v == limit {
			m.R[pc] += uint32(disp)
		}
	case op == 0xf4 || op == 0xf5: // SOBGEQ/GTR
		dst := m.operand(4)
		a := m.value(dst, 4)
		v := a - 1
		disp := signed(m.fetch(1), 1)
		m.put(dst, 4, v)
		m.nz(v, 4)
		m.V = a == 0x80000000
		if int32(v) > 0 || op == 0xf4 && v == 0 {
			m.R[pc] += uint32(disp)
		}
	case op == 0x20:
		m.addp4()
	case op == 0x27:
		m.divp()
	case op == 0xf8:
		m.ashp()
	case op == 0xf9:
		m.cvtlp()
	case op == 0x38:
		m.edit()
	case op == 0x35 || op == 0x37:
		m.comparePacked(op == 0x37)
	case op == 0xb: // CRC, two table-driven nibble steps per byte.
		table, value, n, text := m.addr(1), m.src(4), m.src(2), m.addr(1)
		for i := uint32(0); i < n; i++ {
			value ^= m.read(text+i, 1)
			for j := 0; j < 2; j++ {
				value = value>>4 ^ m.read(table+(value&15)*4, 4)
			}
		}
		m.R[0], m.R[1], m.R[2], m.R[3] = value, 0, 0, text+n
		m.nz(value, 4)
		m.C = false
	case op == 0x2e:
		m.translateAndFill()
	case op == 0x2f:
		m.moveUntil()
	case op == 0x39:
		m.matchChars()
	case op == 0x2a || op == 0x2b:
		n, addr, table, mask := m.src(2), m.addr(1), m.addr(1), m.src(1)
		for n != 0 && (m.read(table+m.read(addr, 1), 1)&mask == 0) == (op == 0x2a) {
			n--
			addr++
		}
		m.R[0], m.R[1], m.R[2], m.R[3] = n, addr, 0, table
		m.N, m.Z, m.V, m.C = false, n == 0, false, false
	case op == 0x3a || op == 0x3b: // LOCC, SKPC
		char, n, addr := m.src(1), m.src(2), m.addr(1)
		for n > 0 && (m.read(addr, 1) != char) == (op == 0x3a) {
			n--
			addr++
		}
		m.R[0], m.R[1] = n, addr
		m.N, m.Z, m.V, m.C = false, n == 0, false, false
	case op == 0xf0:
		m.insert()
	case op == 0xea || op == 0xeb:
		pos, size := int32(m.src(4)), m.src(1)
		v := m.field(pos, size, m.operand(1))
		if op == 0xeb {
			v = ^v
		}
		bit := min(uint32(bits.TrailingZeros32(v)), size)
		m.put(m.operand(4), 4, uint32(pos)+bit)
		m.N, m.Z, m.V, m.C = false, bit == size, false, false
	case op == 0xec || op == 0xed:
		pos, size := int32(m.src(4)), m.src(1)
		v := m.field(pos, size, m.operand(1))
		if op == 0xec && size != 0 {
			v = uint32(int32(v<<(32-size)) >> (32 - size))
		}
		b := m.src(4)
		m.N, m.Z, m.V, m.C = int32(v) < int32(b), v == b, false, v < b
	case op == 0xee || op == 0xef: // EXTV, EXTZV
		pos, size := int32(m.src(4)), m.src(1)
		v := m.field(pos, size, m.operand(1))
		if op == 0xee && size != 0 {
			v = uint32(int32(v<<(32-size)) >> (32 - size))
		}
		m.put(m.operand(4), 4, v)
		m.nz(v, 4)
		m.C = false
	case op >= 0x60 && op <= 0x67 || op == 0x6a || op >= 0x6c && op <= 0x6e || op >= 0x4c && op <= 0x4e || op >= 0x40 && op <= 0x47 || op == 0x50 || op == 0x56 || op == 0x70 || op == 0x71 || op == 0x76:
		m.floating(op)
	case op == 0x0c || op == 0x0d:
		m.probe(op == 0x0d)
	case op == 0xe || op == 0xf:
		m.absoluteQueue(op == 0xe)
	case op >= 0x5c && op <= 0x5f:
		m.queue(op)
	case op == 0x55:
		m.polyF()
	case op == 0x54:
		m.emodf()
	case op == 0x74:
		m.emodd()
	case op == 0xfd:
		ext := m.fetch(1)
		if ext != 0x50 && ext != 0x70 && ext != 0x7d {
			stop("unimplemented extended opcode %#x", ext)
		}
		// G and H floating point are optional on the 11/780. Dispatch the
		// reserved instruction fault with the PC of the first opcode byte.
		m.R[pc] = before.R[pc]
		m.vector(0x10, m.ipl, false)
	case op >= 0xbc && op <= 0xbf:
		m.changeMode(op & 3)
	case op == 0xb8 || op == 0xb9:
		mask := m.src(2)
		if mask&0xff00 != 0 {
			stop("reserved PSW bits")
		}
		v := m.status()
		if op == 0xb8 {
			v |= mask
		} else {
			v &^= mask
		}
		m.psw = uint16(v) & 0xf0
		m.N, m.Z, m.V, m.C = v&8 != 0, v&4 != 0, v&2 != 0, v&1 != 0
	case op == 0xbb || op == 0xba:
		m.pushPopRegs(op == 0xbb)
	case op == 0x29 || op == 0x2d:
		m.compareChars(op == 0x2d)
	case op == 0x28 || op == 0x2c:
		m.movc(op == 0x2c)
	case op == 0x8e || op == 0xae || op == 0xce:
		w := 1 << ((op - 0x8e) / 32)
		a := m.src(w)
		dst := m.operand(w)
		v := -a
		m.put(dst, w, v)
		m.nz(v, w)
		m.C = a != 0
		m.V = a == 1<<uint(8*w-1)
	case op == 0xfa || op == 0xfb:
		m.call(op == 0xfb)
	case op == 4:
		m.ret()
	case op == 0x7c || op == 0x7d:
		var lo, hi uint32
		if op == 0x7d {
			lo, hi = m.quad(m.operand(8))
		}
		m.putQuad(m.operand(8), lo, hi)
		m.N = int32(hi) < 0
		m.Z = lo|hi == 0
		m.V = false
	case op == 0xdc: // MOVPSL
		m.put(m.operand(4), 4, m.status())
	case op == 0xdd:
		v := m.src(4)
		m.push(v)
		m.nz(v, 4)
	case op == 0x9a || op == 0x9b || op == 0x3c: // MOVZBL, MOVZBW, MOVZWL
		srcw, dstw := 1, 4
		if op == 0x9b {
			dstw = 2
		}
		if op == 0x3c {
			srcw = 2
		}
		v := m.src(srcw)
		m.put(m.operand(dstw), dstw, v)
		m.nz(v, dstw)
	case op >= 0x80 && op <= 0x8d || op >= 0xa0 && op <= 0xad || op >= 0xc0 && op <= 0xcd:
		m.binaryOp(op)
	case op >= 0xe0 && op <= 0xe7:
		m.branchBit(op)
	case op == 0xe8 || op == 0xe9:
		v := m.src(4)
		disp := signed(m.fetch(1), 1)
		if (v&1 != 0) == (op == 0xe8) {
			m.R[pc] += uint32(disp)
		}
	case op == 0x58: // ADAWI, atomic on the uniprocessor.
		a := m.src(2)
		dst := m.operand(2)
		if dst.kind == 'm' && dst.v&1 != 0 {
			stop("unaligned ADAWI")
		}
		b := m.value(dst, 2)
		v := b + a
		m.put(dst, 2, v)
		m.nz(v, 2)
		m.V = (^(a ^ b) & (b ^ v) & 0x8000) != 0
		m.C = v > 65535
	case op == 0xd8 || op == 0xd9: // ADWC, SBWC
		a := m.src(4)
		dst := m.operand(4)
		b := m.value(dst, 4)
		var carry uint32
		if m.C {
			carry = 1
		}
		var v, out uint32
		if op == 0xd8 {
			v, out = bits.Add32(b, a, carry)
		} else {
			v, out = bits.Sub32(b, a, carry)
		}
		m.put(dst, 4, v)
		m.nz(v, 4)
		m.C = out != 0
		if op == 0xd8 {
			m.V = int32(^(b^a)&(b^v)) < 0
		} else {
			m.V = int32((b^a)&(b^v)) < 0
		}
	case op == 0xda:
		m.mtpr()
	case op == 0xdb:
		m.mfpr()
	case op == 0x7b: // EDIV
		divisor := int64(int32(m.src(4)))
		lo, hi := m.quad(m.operand(8))
		value := int64(uint64(hi)<<32 | uint64(lo))
		dst, rem := m.operand(4), m.operand(4)
		m.checkDest(dst, 4)
		m.checkDest(rem, 4)
		q, r := int64(int32(lo)), int64(0)
		overflow := true
		if divisor != 0 && !(value == -1<<63 && divisor == -1) {
			result := value / divisor
			if int64(int32(result)) == result {
				q, r, overflow = result, value%divisor, false
			}
		}
		m.put(dst, 4, uint32(q))
		m.put(rem, 4, uint32(r))
		m.nz(uint32(q), 4)
		m.C, m.V = false, overflow
	case op == 0x7a: // EMUL
		a, b, c := int64(int32(m.src(4))), int64(int32(m.src(4))), int64(int32(m.src(4)))
		v := a*b + c
		m.putQuad(m.operand(8), uint32(v), uint32(v>>32))
		m.N, m.Z, m.V, m.C = v < 0, v == 0, false, false
	case op == 0x79: // ASHQ
		count := int8(m.src(1))
		lo, hi := m.quad(m.operand(8))
		x := int64(uint64(hi)<<32 | uint64(lo))
		var y int64
		if count < 0 {
			y = x >> uint(-int(count))
		} else {
			y = x << uint(count)
		}
		m.putQuad(m.operand(8), uint32(y), uint32(y>>32))
		m.N, m.Z, m.V, m.C = y < 0, y == 0, count >= 0 && y>>uint(count) != x, false
	case op == 0x78: // ASHL
		count := signed(m.src(1), 1)
		x := int32(m.src(4))
		dst := m.operand(4)
		var y int32
		if count < 0 {
			y = x >> uint(-count)
		} else {
			y = x << uint(count)
		}
		m.put(dst, 4, uint32(y))
		m.nz(uint32(y), 4)
		m.C = false
		m.V = count >= 0 && y>>uint(count) != x
	case op == 0x8f || op == 0xaf || op == 0xcf: // CASEB/W/L
		w := 1 << ((op - 0x8f) / 32)
		selector, base, limit := m.src(w), m.src(w), m.src(w)
		index := (selector - base) & mask(w)
		m.N = signed(index, w) < signed(limit, w)
		m.Z = index == limit
		m.C = index < limit
		m.V = false
		if index > limit {
			m.R[pc] += 2 * (limit + 1)
		} else {
			m.R[pc] += uint32(signed(m.read(m.R[pc]+2*index, 2), 2))
		}
	case op == 0x3e || op == 0x3f || op == 0x7e || op == 0x7f || op == 0x9e || op == 0x9f || op == 0xde || op == 0xdf:
		w := 1
		switch op & 0xfe {
		case 0x3e:
			w = 2
		case 0xde:
			w = 4
		case 0x7e:
			w = 8
		}
		v := m.addr(w)
		if op&1 == 1 {
			m.push(v)
		} else {
			m.put(m.operand(4), 4, v)
		}
		m.nz(v, 4)
	case op >= 0x90 && op <= 0x97 || op >= 0xb0 && op <= 0xb7 || op >= 0xd0 && op <= 0xd7:
		w := 1 << ((op - 0x90) / 32)
		switch op & 7 {
		case 0:
			v := m.src(w)
			m.put(m.operand(w), w, v)
			m.nz(v, w)
		case 1:
			a, b := m.src(w), m.src(w)
			m.N = signed(a, w) < signed(b, w)
			m.Z = a == b
			m.V = false
			m.C = a < b
		case 2:
			v := ^m.src(w)
			m.put(m.operand(w), w, v)
			m.nz(v, w)
		case 3:
			a, b := m.src(w), m.src(w)
			m.nz(a&b, w)
		case 4:
			m.put(m.operand(w), w, 0)
			m.nz(0, w)
		case 5:
			m.nz(m.src(w), w)
			m.C = false
		case 6, 7:
			dst := m.operand(w)
			a := m.value(dst, w)
			v := a + 1
			if op&7 == 7 {
				v = a - 1
			}
			m.put(dst, w, v)
			m.nz(v, w)
			sign := uint32(1) << uint(8*w-1)
			if op&7 == 6 {
				m.C = a == mask(w)
				m.V = a == sign-1
			} else {
				m.C = a == 0
				m.V = a == sign
			}
		}
	default:
		stop("unimplemented opcode %#02x", op)
	}
	m.Instructions++
	return nil
}
