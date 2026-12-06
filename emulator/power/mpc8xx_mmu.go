package power

import "fmt"

// MPC860 User's Manual, sections 6.1.3, 8.8 and 8.10.
const (
	miCTR  = 784
	mCASID = 793
	mdCTR  = 792

	mpc8xxTLBIndex  = uint64(31 << 8)
	mpc8xxReserve   = uint64(1 << 27)
	mpc8xxEPNValid  = uint32(1 << 9)
	mpc8xxSmallPage = uint32(1 << 3)
	mpc8xxShared    = uint32(1 << 2)
)

type mpc8xxTLBEntry struct {
	epn, twc, rpn uint32
}

type mpc8xxMMU struct {
	active bool
	itlb   [32]mpc8xxTLBEntry
	dtlb   [32]mpc8xxTLBEntry
}

func (c *CPU) mpc8xxEntries(instruction bool) (*[32]mpc8xxTLBEntry, int) {
	if instruction {
		return &c.mpc8xx.itlb, miCTR
	}
	return &c.mpc8xx.dtlb, mdCTR
}

func (c *CPU) mpc8xxReadSPR(spr int) (uint64, bool) {
	epn := c.SPR[mdCTR+3]
	mode := c.SPR[mdCTR]&(1<<26) != 0
	switch spr {
	case mdCTR + 4: // M_TWB supplies the first-level descriptor address.
		shift := uint(20)
		if mode {
			shift = 22
		}
		return c.SPR[spr]&0xfffff000 | ((epn>>shift)&0x3ff)<<2, true
	case mdCTR + 5: // MD_TWC supplies the second-level descriptor address.
		shift := uint(10)
		if mode {
			shift = 12
		}
		return c.SPR[spr]&0xfffff000 | ((epn>>shift)&0x3ff)<<2, true
	}
	return 0, false
}

func (c *CPU) mpc8xxWriteSPR(spr int, value uint64) bool {
	switch spr {
	case miCTR, mdCTR:
		if (c.SPR[spr]^value)&(0xe0000000|1<<25) != 0 {
			c.tlbGen++
		}
		c.SPR[spr] = uint64(uint32(value))
		return true
	case miCTR + 2, mdCTR + 2, mCASID:
		if c.SPR[spr] != uint64(uint32(value)) {
			c.tlbGen++
		}
		c.SPR[spr] = uint64(uint32(value))
		return true
	case miCTR + 3, miCTR + 5, mdCTR + 3, mdCTR + 4, mdCTR + 5, mdCTR + 7:
		c.SPR[spr] = uint64(uint32(value))
		return true
	case miCTR + 6, mdCTR + 6:
		entries, ctr := c.mpc8xxEntries(spr == miCTR+6)
		control := c.SPR[ctr]
		index := int(control & mpc8xxTLBIndex >> 8)
		entry := mpc8xxTLBEntry{uint32(c.SPR[ctr+3]), uint32(c.SPR[ctr+5]), uint32(value)}
		entries[index] = entry
		if c.m.eventRoom() {
			c.m.Event("mpc8xx-tlb-write", c, fmt.Sprintf("spr %d index %d epn %#x twc %#x rpn %#x", spr, index, entry.epn, entry.twc, entry.rpn))
		}
		limit := 32
		if control&mpc8xxReserve != 0 {
			limit = 28
		}
		index = (index + limit - 1) % limit
		c.SPR[ctr] = control&^mpc8xxTLBIndex | uint64(index)<<8
		c.mpc8xx.active = true
		c.tlbGen++
		c.sync = true
		return true
	}
	return false
}

func (e mpc8xxTLBEntry) mask() uint32 {
	switch e.twc >> 2 & 3 {
	case 0:
		if e.rpn&mpc8xxSmallPage != 0 {
			return 0x3fff
		}
		return 0xfff
	case 1:
		return 0x7ffff
	case 3:
		return 0x7fffff
	}
	return 0
}

func (e mpc8xxTLBEntry) matches(ea uint32) bool {
	mask := e.mask()
	return mask != 0 && e.epn&mpc8xxEPNValid != 0 && e.twc&1 != 0 && e.rpn&1 != 0 &&
		(ea^e.epn)&^mask == 0
}

func (c *CPU) mpc8xxInvalidate(ea uint32, all bool) {
	for _, instruction := range []bool{true, false} {
		entries, ctr := c.mpc8xxEntries(instruction)
		if all {
			limit := len(entries)
			if c.SPR[ctr]&mpc8xxReserve != 0 {
				limit -= 4
			}
			clear(entries[:limit])
			c.SPR[ctr] &^= mpc8xxTLBIndex
		} else {
			for i, entry := range entries {
				if entry.matches(ea) {
					entries[i] = mpc8xxTLBEntry{}
				}
			}
		}
	}
	c.mpc8xx.active = true
	c.tlbGen++
	c.sync = true
}

func (c *CPU) mpc8xxTranslate(ea uint64, instruction bool, access int) (uint64, bool, error) {
	entries, ctr := c.mpc8xxEntries(instruction)
	control := c.SPR[ctr]
	problem := c.MSR&MSRPR != 0
	asid := uint32(c.SPR[mCASID]) & 15
	for _, entry := range entries {
		if !entry.matches(uint32(ea)) || entry.rpn&mpc8xxShared == 0 && entry.epn&15 != asid {
			continue
		}
		subpage := uint32(ea>>10) & 3
		if control&(1<<25) != 0 {
			bit := uint32(0x80)
			if problem {
				bit = 0x40
			}
			if entry.rpn&bit == 0 {
				continue
			}
		} else if entry.rpn&(0x80>>subpage) == 0 {
			continue
		}
		readable, writable := c.mpc8xxPermissions(entry, ctr, subpage, instruction, problem)
		if !readable || access&accessWrite != 0 && !writable {
			return 0, false, &TranslateError{EA: ea, Protect: true}
		}
		mask := entry.mask()
		real := uint64(entry.rpn&^mask | uint32(ea)&mask)
		return c.m.realRAMAddress(real), writable, nil
	}
	return 0, false, &TranslateError{EA: ea}
}

func (c *CPU) mpc8xxPermissions(entry mpc8xxTLBEntry, ctr int, subpage uint32, instruction, problem bool) (readable, writable bool) {
	control := c.SPR[ctr]
	group := entry.twc >> 5 & 15
	protection := c.SPR[ctr+2] >> (30 - 2*group) & 3
	if control&(1<<31) != 0 {
		switch protection {
		case 0, 2:
			return false, false
		case 3:
			return true, !instruction
		}
	} else {
		key := uint64(2)
		if problem {
			key = 1
		}
		problem = protection&key != 0
	}

	if control&(1<<30) != 0 && entry.mask() == 0xfff {
		pp := entry.rpn >> (10 - 2*subpage) & 3
		if instruction {
			return pp > 1 || pp == 1 && !problem, false
		}
		return pp != 0 && (!problem || pp >= 2), pp != 0 && (!problem || pp == 3)
	}

	pp := entry.rpn >> 10 & 3
	if entry.rpn&(1<<9) != 0 {
		return pp == 1 && !problem, false
	}
	if instruction {
		return pp != 0 || !problem, false
	}
	return pp != 0 || !problem, (pp == 2 || !problem && pp < 3) && entry.rpn&(1<<8) != 0
}

func (c *CPU) mpc8xxFault(ea uint64, instruction, write, protection bool) {
	_, ctr := c.mpc8xxEntries(instruction)
	c.SPR[ctr+3] = ea&0xfffff000 | uint64(mpc8xxEPNValid) | c.SPR[mCASID]&15
	c.SPR[ctr+5] = 1
	if instruction {
		if protection {
			c.Interrupt(0x1300, c.PC, 0x08000000)
		} else {
			c.Interrupt(0x1100, c.PC, 0x08200000)
		}
		return
	}
	c.DAR = ea
	c.DSISR = 0
	if write {
		c.DSISR = 0x02000000
	}
	if protection {
		c.Interrupt(0x1400, c.PC, 0)
	} else {
		c.Interrupt(0x1200, c.PC, 0)
	}
}
