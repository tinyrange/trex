package power

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	grackleConfigAddr = 0xfec00000
	grackleConfigData = 0xfee00000
	grackleConfigEnd  = 0xfef00000
	imacVideoSlot     = 0x12
	imacVideoIRQ      = 22
	imacIOSlot        = 0x10
)

// grackle models MPC106 configuration cycles for CHRP address map B.
// The processor sees the little-endian register bytes in address order.
type grackle struct {
	address    uint32
	config     [256]byte
	paddington *paddington
	video      *mach64
	usb        *optiUSB
	ramActive  bool
	banks      [8]grackleRAMBank
}

type grackleRAMBank struct {
	start, size, backing uint64
}

func (m *Machine) AttachGrackle() error {
	if m.grackle != nil || m.prep != nil || m.cisco2600 != nil {
		return fmt.Errorf("power: another board or bridge is already attached")
	}
	if m.cfg.PVR>>16 != 8 {
		return fmt.Errorf("power: Grackle attachment requires a PowerPC 750")
	}
	if len(m.Mem) < 1<<20 || len(m.Mem) > 1<<30 || len(m.Mem)%(1<<20) != 0 {
		return fmt.Errorf("power: Grackle RAM must be a whole number of MiB between 1 MiB and 1 GiB")
	}
	g := &grackle{}
	binary.LittleEndian.PutUint32(g.config[:], 0x00021057) // MPC106, Motorola.
	binary.LittleEndian.PutUint32(g.config[4:], 0x00800006)
	binary.LittleEndian.PutUint32(g.config[8:], 0x06000040)
	g.config[0x73] = 0xcd
	binary.LittleEndian.PutUint32(g.config[0xa8:], 0xff010000) // Map B strap.
	m.grackle = g
	return nil
}

func (g *grackle) clone() *grackle {
	if g == nil {
		return nil
	}
	state := *g
	state.video = g.video.clone()
	state.usb = g.usb.clone()
	if g.paddington != nil {
		device := *g.paddington
		device.scc = g.paddington.scc.Clone()
		if device.disk != nil {
			drive := *device.disk
			device.disk = &drive
		}
		if device.cdrom != nil {
			drive := *device.cdrom
			device.cdrom = &drive
		}
		state.paddington = &device
	}
	return &state
}

func (g *grackle) contains(address uint64) bool {
	if g == nil {
		return false
	}
	if address >= grackleConfigAddr && address < grackleConfigEnd || g.paddington.contains(address) || g.usb.contains(address) {
		return true
	}
	_, _, mapped := g.video.aperture(address)
	return mapped
}

func (g *grackle) access(c *CPU, address uint64, size int, write bool, value uint64) (result uint64, ok bool) {
	result, ok = g.cycle(c, address, size, write, value)
	if !ok {
		kind := "read"
		if write {
			kind = "write"
		}
		c.Stop("device", fmt.Sprintf("Grackle PCI %s of %d bytes at %#x is unmapped", kind, size, address))
		c.fault = true
	}
	return result, ok
}

func (g *grackle) cycle(c *CPU, address uint64, size int, write bool, value uint64) (uint64, bool) {
	if address < grackleConfigAddr || address >= grackleConfigEnd {
		if g.usb.contains(address) {
			return g.usb.access(c, address, size, write, value)
		}
		if bar, offset, mapped := g.video.aperture(address); mapped {
			registers := g.paddington != nil && (bar != 0 || offset >= 0x7ff800 && offset < 0x800000)
			if registers && !write {
				g.updateVideoIRQ(c)
			}
			result, ok := g.video.access(bar, offset, size, write, value)
			if registers && write {
				g.updateVideoIRQ(c)
			}
			return result, ok
		}
		return g.paddington.access(c, address, size, write, value)
	}
	lane := int(address & 3)
	if size > 4 || lane+size > 4 {
		return 0, false
	}
	if address < grackleConfigData {
		if size != 4 {
			return 0, false
		}
		if write {
			g.address = bits.ReverseBytes32(uint32(value))
		}
		return uint64(bits.ReverseBytes32(g.address)), true
	}
	// Bus 0, device 0, function 0 is the bridge itself. Empty slots
	// complete the cycle with all bits set.
	bdf := g.address & 0x80ffff00
	offset := int(g.address&0xfc) + lane
	if bdf == 0x80000000|imacIOSlot<<11 && g.paddington != nil {
		return g.paddington.config(offset, size, write, value), true
	}
	if bdf == 0x80000000|imacVideoSlot<<11 && g.video != nil {
		return g.video.config(offset, size, write, value), true
	}
	if bdf == 0x80000000|imacUSBSlot<<11 && g.usb != nil {
		return g.usb.config(offset, size, write, value), true
	}
	if bdf != 0x80000000 {
		return 1<<uint(size*8) - 1, true
	}
	if write {
		for i := range size {
			g.writeByte(offset+i, byte(value>>uint(8*(size-1-i))))
		}
		if offset <= 0xa0 && offset+size > 0x80 {
			g.updateRAM(c.m)
		}
	}
	return loadBE(g.config[offset:], size), true
}

func (g *grackle) updateVideoIRQ(c *CPU) {
	if g.video != nil {
		g.paddington.setIRQ(c, imacVideoIRQ, g.video.advance(c.m.TB()/512))
	}
}

func (g *grackle) updateRAM(m *Machine) {
	enabled := g.config[0xa0]
	if enabled == 0 && !g.ramActive {
		return
	}
	g.ramActive = true
	g.banks = [8]grackleRAMBank{}
	var backing uint64
	for i := range g.banks {
		if enabled&(1<<i) == 0 {
			continue
		}
		start := uint64(g.config[0x80+i])<<20 | uint64(g.config[0x88+i]&3)<<28
		end := uint64(g.config[0x90+i])<<20 | uint64(g.config[0x98+i]&3)<<28 | 0xfffff
		if end >= start {
			size := end - start + 1
			g.banks[i] = grackleRAMBank{start: start, size: size, backing: backing}
			backing += size
		}
	}
	m.hptGen++
}

func (g *grackle) ramAddress(address, installed uint64) uint64 {
	if g == nil || !g.ramActive || address >= 1<<30 {
		return address
	}
	for _, bank := range g.banks {
		if address >= bank.start && address-bank.start < bank.size {
			// Unwired SDRAM address bits mirror the installed banks while
			// the boot firmware tests its provisional bank boundaries.
			return (bank.backing + address - bank.start) % installed
		}
	}
	return address | 1<<32
}

func (g *grackle) writeByte(offset int, value byte) {
	switch {
	case offset == 4:
		g.config[offset] = value & 0x56
	case offset == 5:
		g.config[offset] = value & 1
	case offset == 7:
		g.config[offset] &^= value & 0xf9
	case offset == 0x0c || offset == 0x0d:
		g.config[offset] = value
	case offset >= 0x48 && offset <= 0x5f,
		offset >= 0x70 && offset <= 0x79,
		offset >= 0x80 && offset <= 0xa0,
		offset == 0xa3,
		offset >= 0xa8 && offset <= 0xab,
		offset >= 0xb8 && offset <= 0xbb,
		offset >= 0xc0 && offset <= 0xc7,
		offset >= 0xe0 && offset <= 0xff:
		g.config[offset] = value
	}
}
