package m68k

import (
	"encoding/binary"

	"github.com/tinyrange/trex/emulator/cpu"
)

// mmu040 implements the M68040 translation tables without an ATC.
type mmu040 struct {
	tc, urp, srp, status uint32
	itt, dtt             [2]uint32
}

func (m *mmu040) control(reg uint32) (*uint32, uint32) {
	switch reg {
	case 3:
		return &m.tc, 0xc000
	case 4, 5:
		return &m.itt[reg-4], 0xffffe364
	case 6, 7:
		return &m.dtt[reg-6], 0xffffe364
	case 0x805:
		return &m.status, 0xffffffff
	case 0x806:
		return &m.urp, 0xfffffe00
	case 0x807:
		return &m.srp, 0xfffffe00
	default:
		return nil, 0
	}
}

func (m *mmu040) active() bool {
	return (m.tc|m.itt[0]|m.itt[1]|m.dtt[0]|m.dtt[1])&0x8000 != 0
}

type translated040 struct {
	physical cpu.Memory
	cpu      *CPU
	test     bool
}

func (c *CPU) testTranslation040(memory cpu.Memory, address uint32, read bool) {
	if translated, ok := memory.(translated040); ok {
		memory = translated.physical
	}
	c.mmu.status = 0
	if c.dfc&3 != 1 && c.dfc&3 != 2 {
		return
	}
	access := cpu.Read
	if !read {
		access = cpu.Write
	}
	probe := translated040{physical: memory, cpu: c, test: true}
	_, _ = probe.translate(address, 1, access, true)
}

func (m translated040) SetSupervisor(supervisor bool) {
	if board, ok := m.physical.(interface{ SetSupervisor(bool) }); ok {
		board.SetSupervisor(supervisor)
	}
}

func (m translated040) ResetPeripherals() {
	if board, ok := m.physical.(interface{ ResetPeripherals() }); ok {
		board.ResetPeripherals()
	}
}

func (m translated040) fault(address uint32, size int, access cpu.Access) *BusError {
	fc := uint8(1)
	if access == cpu.Execute {
		fc = 2
	}
	if m.cpu.sr&0x2000 != 0 {
		fc |= 4
	}
	return &BusError{Address: address, FunctionCode: fc, Instruction: access == cpu.Execute,
		Read: access&cpu.Write == 0, Size: size, Translation: true}
}

func (m translated040) translate(address uint32, size int, access cpu.Access, update bool) (uint64, error) {
	regs := &m.cpu.mmu
	supervisor := m.cpu.sr&0x2000 != 0
	instruction := access == cpu.Execute
	if m.test {
		supervisor = m.cpu.dfc&4 != 0
		instruction = m.cpu.dfc&3 == 2
	}
	transparent := regs.dtt
	if instruction {
		transparent = regs.itt
	}
	for _, region := range transparent {
		anyPrivilege := region&0x4000 != 0
		supervisorOnly := region&0x2000 != 0
		ignore := byte(region >> 16)
		basis := byte(region >> 24)
		if region&0x8000 != 0 && (anyPrivilege || supervisor == supervisorOnly) && (byte(address>>24)^basis)&^ignore == 0 {
			if m.test {
				regs.status = 3 // Transparent hit and resident.
			}
			if region&4 != 0 && access&cpu.Write != 0 {
				return 0, m.fault(address, size, access)
			}
			return uint64(address), nil
		}
	}
	if regs.tc&0x8000 == 0 {
		return uint64(address), nil
	}
	root := regs.urp
	if supervisor {
		root = regs.srp
	}
	pageShift := uint(12)
	if regs.tc&0x4000 != 0 {
		pageShift = 13
	}
	write := access&cpu.Write != 0
	pageMask := uint32(1<<pageShift) - 1
	levelAddress := root | (address>>25)*4
	var descriptor [4]byte
	var writeProtect bool
	tableBusError := func() (uint64, error) {
		if m.test {
			regs.status = 0x800
		}
		return 0, m.fault(address, size, access)
	}
	for level := 0; level < 2; level++ {
		if err := m.physical.ReadMemory(uint64(levelAddress), descriptor[:], cpu.Read); err != nil {
			return tableBusError()
		}
		entry := binary.BigEndian.Uint32(descriptor[:])
		if entry&2 == 0 {
			return 0, m.fault(address, size, access)
		}
		writeProtect = writeProtect || entry&4 != 0
		if update && entry&8 == 0 {
			binary.BigEndian.PutUint32(descriptor[:], entry|8)
			if err := m.physical.WriteMemory(uint64(levelAddress), descriptor[:]); err != nil {
				return tableBusError()
			}
		}
		if level == 0 {
			levelAddress = entry&0xfffffe00 | (address>>18&0x7f)*4
		} else {
			indexMask := uint32(1<<(18-pageShift)) - 1
			levelAddress = entry&^(indexMask*4|3) | (address>>pageShift&indexMask)*4
		}
	}
	if err := m.physical.ReadMemory(uint64(levelAddress), descriptor[:], cpu.Read); err != nil {
		return tableBusError()
	}
	entry := binary.BigEndian.Uint32(descriptor[:])
	if entry&3 == 2 {
		levelAddress = entry &^ 3
		if err := m.physical.ReadMemory(uint64(levelAddress), descriptor[:], cpu.Read); err != nil {
			return tableBusError()
		}
		entry = binary.BigEndian.Uint32(descriptor[:])
	}
	if entry&1 == 0 {
		return 0, m.fault(address, size, access)
	}
	writeProtect = writeProtect || entry&4 != 0
	if m.test {
		regs.status = entry&^pageMask | entry&0x7f4 | 1
		if writeProtect {
			regs.status |= 4
		}
	}
	if entry&0x80 != 0 && !supervisor || write && writeProtect {
		return 0, m.fault(address, size, access)
	}
	use := uint32(8)
	if write {
		use |= 0x10
	}
	if update && entry&use != use {
		binary.BigEndian.PutUint32(descriptor[:], entry|use)
		if err := m.physical.WriteMemory(uint64(levelAddress), descriptor[:]); err != nil {
			return tableBusError()
		}
	}
	if m.test && write {
		regs.status |= 0x10
	}
	return uint64(entry&^pageMask | address&pageMask), nil
}

// split uses at most 4 KiB per translated fragment, which also works with
// 8 KiB pages and keeps accesses to adjacent MMIO registers on the same bus.
func (m translated040) split(at uint64, size int, access cpu.Access, act func(uint64, int, int) error) error {
	for offset := 0; offset < size; {
		n := min(size-offset, 4096-int(at&4095))
		physical, err := m.translate(uint32(at), n, access, act != nil)
		if err != nil {
			return err
		}
		if act == nil {
			err = m.physical.CheckMemory(physical, n, access)
		} else {
			err = act(physical, offset, n)
		}
		if fault, ok := err.(*BusError); ok {
			failed := *fault
			failed.Address = uint32(at) + (failed.Address - uint32(physical))
			return &failed
		}
		if err != nil {
			return err
		}
		at += uint64(n)
		offset += n
	}
	return nil
}

func (m translated040) CheckMemory(at uint64, size int, access cpu.Access) error {
	return m.split(at, size, access, nil)
}

func (m translated040) ReadMemory(at uint64, data []byte, access cpu.Access) error {
	out := data
	if int(at&4095)+len(data) > 4096 {
		out = make([]byte, len(data))
	}
	err := m.split(at, len(data), access, func(physical uint64, offset, n int) error {
		return m.physical.ReadMemory(physical, out[offset:offset+n], access)
	})
	if err == nil {
		copy(data, out)
	}
	return err
}

func (m translated040) WriteMemory(at uint64, data []byte) error {
	if int(at&4095)+len(data) > 4096 {
		if err := m.CheckMemory(at, len(data), cpu.Write); err != nil {
			return err
		}
	}
	return m.split(at, len(data), cpu.Write, func(physical uint64, offset, n int) error {
		return m.physical.WriteMemory(physical, data[offset:offset+n])
	})
}
