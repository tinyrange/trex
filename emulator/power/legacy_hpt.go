package power

import "encoding/binary"

// walkClassicPage searches the two eight-entry PTE groups in guest RAM. A
// debugger translation leaves the hardware reference and change bits alone.
func (c *CPU) walkClassicPage(ea uint64, access int, update bool) (uint64, bool, error) {
	sr := c.segmentRegisters[(ea>>28)&15]
	// On the 601, the memory-forced direct-store BUID substitutes the
	// segment register's low nibble for the high nibble of the address.
	if c.m.cfg.PVR>>16 == 1 && sr>>31 != 0 && (sr>>20)&0x1ff == 0x7f && access != accessExec {
		return uint64(sr&15)<<28 | ea&0xfffffff, true, nil
	}
	if sr>>31 != 0 {
		return 0, false, &TranslateError{EA: ea}
	}
	vsid := uint64(sr & 0xffffff)
	hash := vsid ^ ((ea >> 12) & 0xffff)
	sdr1 := c.SPR[25]
	mask := (sdr1&0x1ff)<<10 | 0x3ff
	keyBit := uint(30)
	if c.MSR&MSRPR != 0 {
		keyBit = 29
	}
	key := sr >> keyBit & 1
	for secondary := uint64(0); secondary < 2; secondary++ {
		group := c.m.realRAMAddress((sdr1 & 0xffff0000) | ((hash & mask) << 6))
		if group+64 > uint64(len(c.m.Mem)) {
			break
		}
		tag := uint32(0x80000000 | vsid<<7 | secondary<<6 | (ea>>22)&63)
		for i := group; i < group+64; i += 8 {
			if binary.BigEndian.Uint32(c.m.Mem[i:]) != tag {
				continue
			}
			pte := binary.BigEndian.Uint32(c.m.Mem[i+4:])
			pp := pte & 3
			writable := pp == 2 || key == 0 && pp != 3
			if key != 0 && pp == 0 || access == accessWrite && !writable || access == accessExec && sr&(1<<28) != 0 {
				return 0, false, &TranslateError{EA: ea, Protect: true}
			}
			if update {
				bits := uint32(0x100)
				if access == accessWrite {
					bits |= 0x80
				}
				if pte&bits != bits {
					pte |= bits
					binary.BigEndian.PutUint32(c.m.Mem[i+4:], pte)
					c.m.stored(c, i+4, 4)
				}
			}
			return uint64(pte&0xfffff000) | (ea & 4095), writable && pte&0x80 != 0, nil
		}
		hash = ^hash
	}
	return 0, false, &TranslateError{EA: ea}
}
