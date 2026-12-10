package arm

import (
	"errors"
	"math/bits"
)

var errDataAbort = errors.New("ARM data abort")

func (c *CPU) translate(address uint32, write, user bool) (uint32, uint32) {
	if c.control&1 == 0 {
		return address, 0
	}
	va := address
	if va < 0x02000000 {
		va |= c.fcse
	}
	l1, err := c.Bus.Read(c.table|(va>>18&0x3ffc), 4)
	if err != nil {
		return 0, 0xc
	}
	t := l1 & 3
	domain := l1 >> 5 & 15
	domainBits := domain << 4
	var physical, access, domainFault, permissionFault uint32
	switch t {
	case 0:
		return 0, 5
	case 2:
		physical = l1&0xfff00000 | va&0xfffff
		access = l1 >> 10 & 3
		domainFault, permissionFault = 9, 13
	case 1, 3:
		address := l1&0xfffffc00 | va>>10&0x3fc
		if t == 3 {
			address = l1&0xfffff000 | va>>8&0xffc
		}
		l2, err := c.Bus.Read(address, 4)
		if err != nil {
			return 0, domainBits | 0xe
		}
		domainFault, permissionFault = 11, 15
		switch l2 & 3 {
		case 0:
			return 0, domainBits | 7
		case 1:
			physical = l2&0xffff0000 | va&0xffff
			access = l2 >> (4 + 2*(va>>14&3)) & 3
		case 2:
			physical = l2&0xfffff000 | va&0xfff
			access = l2 >> (4 + 2*(va>>10&3)) & 3
		case 3:
			if t != 3 {
				return 0, domainBits | 7
			}
			physical = l2&0xfffffc00 | va&0x3ff
			access = l2 >> 4 & 3
		}
	}
	switch c.domains >> (domain * 2) & 3 {
	case 3:
		return physical, 0
	case 1:
		allowed := false
		switch access {
		case 0:
			// ARMv5 S/R controls assign the otherwise reserved AP=0 region.
			s, r := c.control&(1<<8) != 0, c.control&(1<<9) != 0
			allowed = !write && ((s && !r && !user) || (!s && r))
		case 1:
			allowed = !user
		case 2:
			allowed = !user || !write
		case 3:
			allowed = true
		}
		if allowed {
			return physical, 0
		}
		return 0, domainBits | permissionFault
	default:
		return 0, domainBits | domainFault
	}
}

func (c *CPU) dataAddress(address uint32, width int, write, user bool) (uint32, uint32, error) {
	if width > 1 && address&uint32(width-1) != 0 && c.control&2 != 0 {
		c.fsr, c.far = 1, address
		return 0, 0, errDataAbort
	}
	aligned := address &^ uint32(width-1)
	pa, fault := c.translate(aligned, write, user || c.CPSR&31 == modeUser)
	if fault != 0 {
		c.fsr, c.far = fault, address
		return 0, 0, errDataAbort
	}
	return pa, address - aligned, nil
}

func (c *CPU) load(address uint32, width int, user bool) (uint32, error) {
	pa, shift, err := c.dataAddress(address, width, false, user)
	if err != nil {
		return 0, err
	}
	value, err := c.Bus.Read(pa, width)
	if width == 4 && shift != 0 {
		value = bits.RotateLeft32(value, -int(shift*8))
	}
	if width == 2 && shift != 0 {
		value = bits.RotateLeft32(value, -8)
	}
	return value, err
}

func (c *CPU) store(address uint32, width int, value uint32, user bool) error {
	pa, _, err := c.dataAddress(address, width, true, user)
	if err != nil {
		return err
	}
	return c.Bus.Write(pa, width, value)
}

// DMA accesses the guest's virtual address space using privileged mappings.
// DMA may span pages and returns a fault before copying if a mapping is absent.
func (c *CPU) DMA(address uint32, p []byte, write bool) error {
	if uint64(address)+uint64(len(p)) > 1<<32 {
		return errDataAbort
	}
	type region struct {
		addr uint32
		size int
	}
	var regions []region
	for remaining := len(p); remaining > 0; {
		n := min(remaining, int(1024-address%1024))
		physical, fault := c.translate(address, write, false)
		if fault != 0 {
			return errDataAbort
		}
		regions = append(regions, region{physical, n})
		address += uint32(n)
		remaining -= n
	}
	for _, r := range regions {
		for i := range p[:r.size] {
			if write {
				if err := c.Bus.Write(r.addr+uint32(i), 1, uint32(p[i])); err != nil {
					return err
				}
			} else {
				b, err := c.Bus.Read(r.addr+uint32(i), 1)
				if err != nil {
					return err
				}
				p[i] = byte(b)
			}
		}
		p = p[r.size:]
	}
	return nil
}
