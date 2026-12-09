package power

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/tinyrange/trex/emulator/usb"
)

const (
	imacUSBSlot = 0x14
	imacUSBIRQ  = 28
	optiUSBSize = 0x1000
)

type optiUSB struct {
	pci  [256]byte
	host *usb.OHCI
}

func newOptiUSB() *optiUSB {
	d := &optiUSB{host: usb.NewOHCI()}
	binary.LittleEndian.PutUint32(d.pci[:], 0xc8611045)
	binary.LittleEndian.PutUint32(d.pci[8:], 0x0c031010)
	d.pci[7] = 2 // Medium DEVSEL timing.
	d.pci[0x3c], d.pci[0x3d] = imacUSBIRQ, 1
	return d
}

func (d *optiUSB) clone() *optiUSB {
	if d == nil {
		return nil
	}
	state := *d
	state.host = d.host.Clone()
	return &state
}

func (d *optiUSB) config(offset, size int, write bool, value uint64) uint64 {
	if write {
		for i := range size {
			val := byte(value >> (8 * (size - 1 - i)))
			switch register := offset + i; register {
			case 4:
				d.pci[register] = val & 0x46
			case 7:
				d.pci[register] &^= val & 0xf9
			case 0x0c, 0x0d, 0x11, 0x12, 0x13, 0x3c:
				d.pci[register] = val
			}
		}
		d.pci[0x11] &= 0xf0
	}
	return loadBE(d.pci[offset:], size)
}

func (d *optiUSB) base() uint64 {
	return uint64(binary.LittleEndian.Uint32(d.pci[0x10:]))
}

func (d *optiUSB) contains(address uint64) bool {
	if d == nil || d.pci[4]&2 == 0 {
		return false
	}
	base := d.base()
	return base >= 0x80000000 && address >= base && address-base < optiUSBSize
}

func (d *optiUSB) access(c *CPU, address uint64, size int, write bool, value uint64) (uint64, bool) {
	offset := uint32(address - d.base())
	if size != 4 || offset&3 != 0 {
		return 0, false
	}
	now := c.m.TB() / 512
	if write {
		d.host.Write(offset, bits.ReverseBytes32(uint32(value)), now)
		c.m.grackle.paddington.setIRQ(c, imacUSBIRQ, d.host.Interrupt())
	}
	return uint64(bits.ReverseBytes32(d.host.Read(offset, now))), true
}

func (d *optiUSB) poll(c *CPU) {
	d.host.Poll(c.m.TB()/512, optiUSBRAM{c.m}, d.pci[4]&4 != 0)
	c.m.grackle.paddington.setIRQ(c, imacUSBIRQ, d.host.Interrupt())
}

type optiUSBRAM struct{ machine *Machine }

func (m optiUSBRAM) ReadUSB(address uint32, data []byte) error {
	r := m.machine.realRAMAddress(uint64(address))
	size := uint64(len(m.machine.Mem))
	if r > size || uint64(len(data)) > size-r {
		return fmt.Errorf("OPTi USB read at %#x+%x outside RAM", address, len(data))
	}
	copy(data, m.machine.Mem[r:])
	return nil
}

func (m optiUSBRAM) WriteUSB(address uint32, data []byte) error {
	r := m.machine.realRAMAddress(uint64(address))
	return m.machine.WriteReal(r, data)
}
