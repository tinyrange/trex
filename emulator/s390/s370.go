package s390

import "fmt"

// System/370 architecture mode: basic-control and extended-control PSWs,
// System/370 dynamic address translation with 2K or 4K pages and 64K or 1M
// segments, channel I/O through START I/O and the CSW, the interval timer,
// and storage keys per 2K block.

// encode370 returns the System/370 BC- or EC-mode PSW.
func (p PSW) encode370() uint64 {
	var b [8]byte
	ctl := p.Key<<4 | b2(p.MC)<<2 | b2(p.Wait)<<1 | b2(p.Problem)
	if p.S360 {
		ctl |= b2(p.ASCII) << 3
	}
	if p.BC || p.S360 {
		b[0] = p.SysMask
		b[1] = ctl
		b[2], b[3] = byte(p.IntCode>>8), byte(p.IntCode)
		b[4] = p.ILC<<6 | (p.CC&3)<<4 | p.ProgMask&0xf
	} else {
		b[0] = b2(p.PER)<<6 | b2(p.DAT)<<2 | b2(p.IO)<<1 | b2(p.Ext)
		b[1] = ctl | 0x08
		b[2] = (p.CC&3)<<4 | p.ProgMask&0xf
		if p.AS == 2 {
			b[2] |= 0x80 // secondary-space mode
		}
	}
	b[5], b[6], b[7] = byte(p.IA>>16), byte(p.IA>>8), byte(p.IA)
	return be.Uint64(b[:])
}

func b2(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// decode370 decodes a System/370 PSW; ok is false for an EC-mode PSW with
// nonzero reserved bits.
func decode370(x uint64) (p PSW, ok bool) {
	var b [8]byte
	be.PutUint64(b[:], x)
	p.S370 = true
	p.Key = b[1] >> 4
	p.MC = b[1]&0x04 != 0
	p.Wait = b[1]&0x02 != 0
	p.Problem = b[1]&0x01 != 0
	p.IA = uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
	ok = true
	if b[1]&0x08 == 0 {
		p.BC = true
		p.SysMask = b[0]
		p.IO = b[0]&0xfe != 0
		p.Ext = b[0]&0x01 != 0
		p.IntCode = uint16(b[2])<<8 | uint16(b[3])
		p.ILC = b[4] >> 6
		p.CC = b[4] >> 4 & 3
		p.ProgMask = b[4] & 0xf
		return p, true
	}
	p.PER = b[0]&0x40 != 0
	p.DAT = b[0]&0x04 != 0
	p.IO = b[0]&0x02 != 0
	p.Ext = b[0]&0x01 != 0
	if b[2]&0x80 != 0 {
		p.AS = 2
	}
	p.CC = b[2] >> 4 & 3
	p.ProgMask = b[2] & 0xf
	if b[0]&0xb8 != 0 || b[2]&0x40 != 0 || b[3] != 0 || b[4] != 0 {
		ok = false
	}
	return p, ok
}

// decode360 decodes a System/360 PSW: bit 12 is the USASCII-8 mode bit.
func decode360(x uint64) PSW {
	p, _ := decode370(x &^ (1 << 51))
	p.BC, p.S360 = true, true
	p.ASCII = x&(1<<51) != 0
	p.SysMask = byte(x >> 56)
	p.IO = p.SysMask&0xfe != 0
	p.Ext = p.SysMask&0x01 != 0
	return p
}

// decodePSW decodes a PSW in the machine's architecture.
func (c *CPU) decodePSW(x uint64) (PSW, bool) {
	if c.M.S360 {
		return decode360(x), true
	}
	if c.M.S370 {
		return decode370(x)
	}
	return DecodePSW(x)
}

// ---- Interval timer ----

// Interval-timer units (bit 31) per TOD unit: the timer's bit 23 counts
// 1/300 s, so bit 31 counts 1/76800 s; a TOD unit is 1/4096 microsecond.
const itNum, itDen = 3, 160000

func (c *CPU) intervalTicks() uint64 {
	return (c.M.tod - c.itBase) * itNum / itDen
}

func (c *CPU) intervalPSAStopped9020() bool {
	return !c.M.cfg.NoIntervalTimer && c.maintenance9020.timerInhibitSince == 0 && c.psaUnavailable9020()
}

func (c *CPU) psaUnavailable9020() bool {
	return c.M.Model9020 && (!c.storageConfigured9020(c.Prefix) || c.M.storageStopped9020(c.Prefix))
}

// intervalTimer decrements the timer word at real location 80 for elapsed
// time and reports whether its interruption is pending.
func (c *CPU) intervalTimer() bool {
	if c.M.cfg.NoIntervalTimer || c.maintenance9020.timerInhibitSince != 0 {
		return false
	}
	units := c.intervalTicks()
	if d := units - c.itDone; d > 0 && !c.psaUnavailable9020() {
		a := c.realToAbs(0x50)
		old := int64(int32(be.Uint32(c.S.Mem[a:])))
		v := old - int64(d)
		be.PutUint32(c.S.Mem[a:], uint32(v))
		if old >= 0 && v < 0 {
			c.itPending = true
		}
		c.itDone = units
	}
	return c.itPending
}

// intervalDeadline returns the TOD value at which the timer next goes from
// positive to negative.
func (c *CPU) intervalDeadline() (uint64, bool) {
	if c.M.cfg.NoIntervalTimer || c.maintenance9020.timerInhibitSince != 0 {
		return 0, false
	}
	target := c.itDone + 1
	if !c.psaUnavailable9020() {
		if c.intervalTimer() {
			return 0, false
		}
		v := int32(be.Uint32(c.S.Mem[c.realToAbs(0x50):]))
		if v < 0 {
			return 0, false
		}
		target = c.itDone + uint64(v) + 1
	}
	return c.itBase + (target*itDen+itNum-1)/itNum, true
}

// ---- Dynamic address translation ----

// dat370 walks the System/370 translation tables. It returns the real
// address, or a nonzero exception code with the table-entry real address.
func (c *CPU) dat370(v uint32) (real uint32, segProt bool, code uint16, entry uint32, lengthViolation bool) {
	v &= 0x00ffffff
	cr0 := c.CR[0]
	var pshift, sshift uint
	switch cr0 >> 22 & 3 {
	case 1:
		pshift = 11
	case 2:
		pshift = 12
	default:
		return 0, false, pgmTranslationSpec, 0, false
	}
	switch cr0 >> 19 & 3 {
	case 0:
		sshift = 16
	case 2:
		sshift = 20
	default:
		return 0, false, pgmTranslationSpec, 0, false
	}
	if cr0&0x00200000 != 0 { // bit 10 must be zero
		return 0, false, pgmTranslationSpec, 0, false
	}
	std := c.CR[1]
	stl := std >> 24
	sto := std & 0x00ffffc0
	sx := v >> sshift
	steAddr := sto + sx*4
	if sx>>4 > stl {
		return 0, false, pgmSegment, steAddr, true
	}
	ste := c.readRealWord(steAddr)
	if ste&1 != 0 {
		return 0, false, pgmSegment, steAddr, false
	}
	ptl := ste >> 28
	pto := ste & 0x00fffff8
	width := sshift - pshift
	px := v >> pshift & (1<<width - 1)
	pteAddr := pto + px*2
	if px>>(width-4) > ptl {
		return 0, false, pgmPage, pteAddr, true
	}
	pte := uint32(be.Uint16(c.S.Mem[c.realAbs(pteAddr, accFetch):]))
	if pshift == 12 {
		if pte&0x0008 != 0 {
			return 0, false, pgmPage, pteAddr, false
		}
		// Bit 15 is not examined (MVS sets it).
		real = pte>>4<<12 | (pte>>1&3)<<24 | v&0xfff
	} else {
		if pte&0x0004 != 0 {
			return 0, false, pgmPage, pteAddr, false
		}
		real = pte>>3<<11 | v&0x7ff
	}
	return real, ste&0x4 != 0, 0, 0, false
}

// translate370 maps a virtual address through System/370 DAT with the TLB.
func (c *CPU) translate370(v uint32, acc access) (uint32, bool) {
	v &= 0x00ffffff
	std := c.CR[1]
	vpage := v >> 11
	i := (vpage ^ (std >> 11)) & (tlbSize - 1)
	e := &c.tlb[i]
	if e.valid && e.vpage == vpage && e.std == std {
		return e.real | v&0x7ff, e.prot
	}
	real, prot, code, _, _ := c.dat370(v)
	if code != 0 {
		c.excAddr = v
		c.program(code)
	}
	*e = tlbEntry{std: std, vpage: vpage, real: real &^ 0x7ff, prot: prot, valid: true}
	return real, prot
}

// lra370 is LOAD REAL ADDRESS in System/370 mode.
func (c *CPU) lra370(r1 int, a uint32) {
	real, _, code, entry, length := c.dat370(a)
	switch {
	case code == pgmTranslationSpec:
		c.program(code)
	case length:
		c.GR[r1] = entry
		c.PSW.CC = 3
	case code == pgmSegment:
		c.GR[r1] = entry
		c.PSW.CC = 1
	case code == pgmPage:
		c.GR[r1] = entry
		c.PSW.CC = 2
	default:
		c.GR[r1] = real
		c.PSW.CC = 0
	}
}

// ---- Storage keys (2K blocks) ----

// ssk370 is SET STORAGE KEY; isk370 is INSERT STORAGE KEY.
func (c *CPU) ssk370(r1, r2 int) {
	c.privileged()
	a := c.GR[r2] & 0x00fffff0
	if c.GR[r2]&0xf != 0 {
		c.program(pgmSpecification)
	}
	abs := c.realAbs(a, accFetch)
	mask := byte(0xfe)
	if c.M.cfg.IOCE {
		mask = 0xf0 // The standalone IOCE preprocessor has four-bit keys (D10450).
	}
	key := byte(c.GR[r1]) & mask
	if c.interleaveMode9020() != 0 {
		other := c.realAbs(a+oddBank9020, accFetch)
		*c.S.key(other) = key
		c.storeKeyParity9020(other)
	}
	*c.S.key(abs) = key
	c.storeKeyParity9020(abs)
	if c.maintenance9020.reverseSumParity {
		c.storageKeyCheck9020(abs, seSetKey9020, true)
	}
}

func (c *CPU) isk370(r1, r2 int) {
	c.privileged()
	a := c.GR[r2] & 0x00fffff0
	if c.GR[r2]&0xf != 0 {
		c.program(pgmSpecification)
	}
	abs := c.realAbs(a, accFetch)
	c.storageKeyCheck9020(abs, seInsertKey9020, false)
	k := *c.S.key(abs)
	if c.interleaveMode9020() != 0 {
		// The 7201-02 inserts the OR of the two key-out cycles.
		other := c.realAbs(a+oddBank9020, accFetch)
		c.storageKeyCheck9020(other, seInsertKey9020, false)
		k |= *c.S.key(other)
	}
	mask := byte(0xfe)
	if c.PSW.BC {
		mask = 0xf8
	}
	if c.M.cfg.IOCE {
		mask = 0xf0
	}
	c.GR[r1] = c.GR[r1]&^0xff | uint32(k&mask)
}

// rrb370 is RESET REFERENCE BIT.
func (c *CPU) rrb370(a uint32) {
	c.privileged()
	k := c.S.key(c.realAbs(a&0x00ffffff, accFetch))
	c.PSW.CC = 0
	if *k&keyRef != 0 {
		c.PSW.CC |= 2
	}
	if *k&keyChg != 0 {
		c.PSW.CC |= 1
	}
	*k &^= keyRef
}

// ---- Channel I/O ----

// csw returns the channel-status word for a subchannel's status.
func (x *Subchannel) csw() uint64 {
	return uint64(x.key&0xf)<<60 | uint64(x.ccwaddr&0x00ffffff)<<32 |
		uint64(x.devStatus)<<24 | uint64(x.schStatus)<<16 | uint64(x.residual)
}

func (c *CPU) storeCSW(x *Subchannel) {
	c.storeChannelStatus370(x.devno, x.csw())
}

func (c *CPU) fetchCAW370(devno uint16) uint32 {
	c.checkIOPSA9020(devno)
	addr := c.iocePSAAddress9020(0x48, accFetch)
	c.M.CSS.latchIOCEStorage9020(devno, addr, 4, accFetch, 0)
	return be.Uint32(c.S.Mem[addr:])
}

func (c *CPU) storeChannelStatus370(devno uint16, status uint64) {
	c.checkIOPSA9020(devno)
	addr := c.iocePSAAddress9020(0x40, accStore)
	be.PutUint64(c.S.Mem[addr:], status)
	*c.S.key(addr) |= keyRef | keyChg
	c.M.CSS.latchIOCEStorage9020(devno, addr, 8, accStore, 0)
}

func (c *CPU) iocePSAAddress9020(offset uint32, acc access) uint32 {
	if !c.M.Model9020 {
		return c.lowAbs(offset, acc)
	}
	addr := c.Prefix + offset
	return c.M.CSS.ioceInterleave9020(addr).physical(addr)
}

func ioceLockoutCode9020(devno uint16) uint16 {
	ioce := devno >> 10
	if ioce >= 3 {
		return pgmSEStopped9020
	}
	return 0x40 >> ioce
}

// The IOCE reports PSA lockout if an I/O instruction needs the stopped PSA.
func (c *CPU) checkIOPSA9020(devno uint16) {
	if !c.ioceCanAccessPSA9020(devno) {
		c.PSW.CC = 3
		panic(programCheck{code: ioceLockoutCode9020(devno)})
	}
}

func (c *CPU) ioceCanAccessPSA9020(devno uint16) bool {
	return !c.M.storageStopped9020(c.Prefix) && c.M.CSS.ioceStorageConfigured9020(devno, c.Prefix)
}

// channelEnabled reports whether I/O interruptions from a channel are
// enabled by the PSW and, in EC mode, control register 2.
func (c *CPU) channelEnabled(ch uint16) bool {
	if c.PSW.BC {
		if ch < 6 {
			return c.PSW.SysMask&(0x80>>ch) != 0
		}
		return c.PSW.SysMask&0x02 != 0
	}
	return c.PSW.IO && ch < 32 && c.CR[2]&(0x80000000>>ch) != 0
}

// takeIO370 takes a pending I/O interruption: the CSW is stored and the
// device address identifies the source.
func (c *CPU) takeIO370() bool {
	if c.ioDelay > 0 {
		return false
	}
	if c.M.p390 != nil {
		return c.M.p390.takeIO370(c)
	}
	for _, x := range c.M.CSS.subs {
		if !c.channelEnabled(x.devno>>8) || !c.ioceConfigured9020(x.devno>>10) || c.M.CSS.ioceMachineCheckPending9020(x.devno) ||
			(!x.pciIRQ && (!x.pending || !x.irq)) {
			continue
		}
		if !c.ioceCanAccessPSA9020(x.devno) {
			// The failed IOCE status store loses this I/O interruption.
			// The CE reports lockout through the alternate program PSW.
			if x.pciIRQ {
				x.pciIRQ, x.pciAt = false, c.Instructions
			} else {
				c.M.CSS.accept370(x)
			}
			c.ia, c.next = c.PSW.IA, c.PSW.IA
			c.takeProgram(ioceLockoutCode9020(x.devno), false)
			return true
		}
		if x.pciIRQ {
			// Program-controlled interruption: the channel program is
			// still working; the CSW identifies the next CCW.
			c.PSW.Wait = false
			x.pciIRQ = false
			x.pciAt = c.Instructions
			c.storeChannelStatus370(x.devno, uint64(x.key&0xf)<<60|uint64(x.blockAddr&0x00ffffff)<<32|uint64(scsPCI)<<16)
			if c.PSW.BC {
				c.PSW.IntCode = x.devno
			} else {
				c.setLowHalf(0xba, x.devno)
			}
			c.M.Interrupts["io-pci"]++
			c.swap(pswIOOld, pswIONew)
			return true
		}
		c.PSW.Wait = false
		c.storeCSW(x)
		if c.M.TraceIO && !c.M.TraceIOSkip[x.devno] {
			c.M.event("io", c, fmt.Sprintf("interrupt %04X csw %016X", x.devno, be.Uint64(c.S.Mem[c.realToAbs(0x40):])))
		}
		c.M.CSS.accept370(x)
		if c.PSW.BC {
			c.PSW.IntCode = x.devno
		} else {
			c.setLowHalf(0xba, x.devno)
		}
		c.M.Interrupts["io"]++
		c.swap(pswIOOld, pswIONew)
		return true
	}
	return false
}

// stidc is STORE CHANNEL ID: channel 0 is a byte multiplexer, others are
// block multiplexers.
func (c *CPU) stidc(a uint32) {
	c.privileged()
	ch := uint16(a) >> 8
	if c.M.p390 != nil {
		c.PSW.CC = 3
		for n := 0; n < 512; n++ {
			s := c.M.p390.catalogEntry(uint16(n))
			if s != nil && uint16(s[6]) == ch {
				id := uint32(0x20000000)
				if ch == 0 {
					id = 0x10000000
				}
				c.setLowWord(0xa8, id)
				c.PSW.CC = 0
				return
			}
		}
		return
	}
	for _, x := range c.M.CSS.subs {
		if x.devno>>8 == ch {
			id := uint32(0x20000000)
			if ch == 0 {
				id = 0x10000000
			}
			c.setLowWord(0xa8, id)
			c.PSW.CC = 0
			return
		}
	}
	c.PSW.CC = 3
}
