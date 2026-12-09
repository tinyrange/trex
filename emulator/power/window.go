package power

import "fmt"

// TranslationWindow is a backend-owned linear mapping, independent of the
// guest's hashed page table. It can represent a firmware real-memory alias.
type TranslationWindow struct {
	Effective, Real, Size uint64
	Write, Execute, User  bool
	PhysicalAlias         bool
}

// MapWindow installs a page-aligned, non-overlapping translation window.
// Windows take precedence over HPT entries and survive guest HPT invalidation.
// A physical alias also decodes addresses in real mode and must be outside
// the machine's primary RAM range.
func (m *Machine) MapWindow(w TranslationWindow) error {
	if w.Size == 0 || (w.Effective|w.Real|w.Size)&4095 != 0 || w.Effective+w.Size < w.Effective || w.Real > uint64(len(m.Mem)) || w.Size > uint64(len(m.Mem))-w.Real {
		return fmt.Errorf("power: invalid translation window %x/%x+%x", w.Effective, w.Real, w.Size)
	}
	if w.PhysicalAlias && (w.Effective < uint64(len(m.Mem)) || w.Effective+w.Size > 1<<60 || !w.Write || !w.Execute) {
		return fmt.Errorf("power: physical RAM alias must be writable and executable outside primary RAM")
	}
	if w.PhysicalAlias {
		for _, region := range m.roms {
			if w.Effective < region.base+uint64(len(region.data)) && region.base < w.Effective+w.Size {
				return fmt.Errorf("power: physical RAM alias overlaps ROM")
			}
		}
	}
	for _, old := range m.windows {
		if w.Effective < old.Effective+old.Size && old.Effective < w.Effective+w.Size {
			return fmt.Errorf("power: overlapping translation windows")
		}
	}
	m.windows = append(m.windows, w)
	m.hptGen++
	return nil
}

func (m *Machine) realRAMAddress(address uint64) uint64 {
	for _, w := range m.windows {
		if w.PhysicalAlias && address >= w.Effective && address-w.Effective < w.Size {
			return w.Real + address - w.Effective
		}
	}
	return m.grackle.ramAddress(address, uint64(len(m.Mem)))
}

func (c *CPU) translateWindow(ea uint64, access int) (uint64, bool, error) {
	for _, w := range c.m.windows {
		if ea < w.Effective || ea-w.Effective >= w.Size {
			continue
		}
		if access&accessWrite != 0 && !w.Write || access&accessExec != 0 && !w.Execute || c.MSR&MSRPR != 0 && !w.User {
			return 0, true, &TranslateError{EA: ea, Protect: true}
		}
		return w.Real + ea - w.Effective, true, nil
	}
	return 0, false, nil
}
