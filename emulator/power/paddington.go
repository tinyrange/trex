package power

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/emulator/ata"
	"github.com/tinyrange/trex/emulator/z8530"
)

const paddingtonBARSize = 0x80000
const (
	paddingtonIRQEmulation = 1 << 31
	paddingtonDMAIRQMask   = 0x000007ff
	paddingtonLevelMask    = 0x1ff00000
)

type heathrowIRQBank struct {
	events, mask, levels uint32
}

type paddington struct {
	pci       [256]byte
	irq       [2]heathrowIRQBank
	mbcr      uint32
	fcr       uint32
	aux       uint32
	scc       z8530.Port
	serial    *channel.Memory
	operator  *channel.Memory
	cuda      cuda
	sound     burgundy
	mesh      mesh
	floppy    swim3
	nvram     [8192]byte
	dma       [16]dbdmaChannel
	ataTiming [2][4]byte
	disk      *ata.Disk
	cdrom     *ata.Packet
	ethernet  bmac
}

func newPaddington() *paddington {
	p := &paddington{cuda: newCUDA(), mesh: newMESH(), floppy: newSWIM3()}
	binary.LittleEndian.PutUint32(p.pci[:], 0x0017106b)
	// Paddington is the board's interrupt controller. Its IRQ runs
	// directly to the CPU, so its PCI header has no interrupt pin.
	p.pci[0x0b] = 0xff
	p.ethernet.phy[0], p.ethernet.phy[1], p.ethernet.phy[4] = 0x3100, 0x7809, 0x01e1
	p.scc.SetDisconnected()
	return p
}

func (p *paddington) config(offset, size int, write bool, value uint64) uint64 {
	if write {
		for i := range size {
			b := byte(value >> uint(8*(size-1-i)))
			switch reg := offset + i; reg {
			case 4:
				p.pci[reg] = b & 0x16
			case 0x0c, 0x0d, 0x12, 0x13, 0x3c:
				p.pci[reg] = b
			}
		}
		p.pci[0x12] &= 0xf8
	}
	return loadBE(p.pci[offset:], size)
}

func (p *paddington) base() uint64 {
	return uint64(binary.LittleEndian.Uint32(p.pci[0x10:]))
}

func (p *paddington) contains(address uint64) bool {
	if p == nil || p.pci[4]&2 == 0 {
		return false
	}
	base := p.base()
	return base >= 0x80000000 && address >= base && address-base < paddingtonBARSize
}

func (p *paddington) access(c *CPU, address uint64, size int, write bool, value uint64) (uint64, bool) {
	offset := address - p.base()
	if offset >= 0x10000 && offset < 0x10100 && size == 1 {
		data := p.mesh.access(int((offset-0x10000)>>4), write, byte(value), c.m.TB()/512)
		p.setIRQ(c, 12, p.mesh.interrupt())
		return uint64(data), true
	}
	if offset >= 0x11000 && offset < 0x11800 {
		return p.ethernet.access(offset-0x11000, size, write, value)
	}
	if offset >= 0x20000 && offset < 0x22000 {
		channel, regOffset := (offset-0x20000)>>12, offset&0xfff
		if regOffset == 0x200 && size == 4 {
			timing := p.ataTiming[channel][:]
			if write {
				binary.BigEndian.PutUint32(timing, uint32(value))
			}
			return loadBE(timing, size), true
		}
		reg := int(regOffset >> 4)
		if regOffset == 0x160 {
			reg = 8
		} else if regOffset&15 != 0 || reg > 7 {
			return 0, false
		}
		var device ata.TaskFile
		irq := 13 + int(channel)
		if channel == 0 && p.disk != nil {
			device = p.disk
		} else if channel == 1 && p.cdrom != nil {
			device = p.cdrom
		}
		if device == nil {
			if reg == 0 {
				return 1<<uint(size*8) - 1, true
			}
			return 0, true
		}
		if size > 4 {
			return 0, false
		}
		var buf [4]byte
		for i := range size {
			buf[i] = byte(value >> uint(8*(size-1-i)))
		}
		if channel == 0 && reg == 7 && size == 1 && write && p.disk.AcceptsCommandWrite() {
			// An accepted command lowers ATA INTRQ before data is ready.
			// Preserve both transitions when the native drive fills the
			// data buffer synchronously, so the edge latch sees the new IRQ.
			p.setIRQ(c, irq, false)
		}
		if err := device.Access(reg, buf[:size], write); err != nil {
			c.Stop("device", err.Error())
			c.fault = true
			return 0, true
		}
		p.setIRQ(c, irq, device.Interrupt())
		return loadBE(buf[:], size), true
	}
	if offset >= 0x8000 && offset < 0x9000 && size == 4 {
		channel := (offset - 0x8000) >> 8
		data, err := p.dma[channel].access(offset&0xff, write, value)
		if err != nil {
			c.Stop("device", err.Error())
			c.fault = true
		}
		return data, true
	}
	if offset >= 0x60000 && offset < 0x80000 && offset&15 == 0 && size == 1 {
		index := (offset - 0x60000) >> 4
		if write {
			p.nvram[index] = byte(value)
		}
		return uint64(p.nvram[index]), true
	}
	if offset >= 0x14000 && offset <= 0x14050 && size == 4 {
		return p.sound.access(c.m.TB()/512, offset-0x14000, write, value)
	}
	if offset >= 0x12000 && offset < 0x13000 && (size == 1 || size == 2 && offset&1 == 0) {
		// The compatibility window selects the channel before the
		// data/control line, with the register replicated on both lanes.
		port := (offset&2)<<1 | (offset&4)>>1
		data, ok := p.accessSCC(c, port, write, byte(value))
		if size == 2 {
			data *= 0x101
		}
		return data, ok
	}
	if offset >= 0x13000 && offset < 0x13040 && size == 1 {
		port := (offset - 0x13000) >> 4 << 1
		return p.accessSCC(c, port, write, byte(value))
	}
	if offset >= 0x15000 && offset+uint64(size) <= 0x15100 {
		// MacIO decodes the SWIM3 register above the four low address bits.
		// Wider PCI cycles reach its byte-wide port on successive lanes.
		now := c.m.TB() / 512
		var data uint64
		for i := range size {
			register := byte((offset + uint64(i) - 0x15000) >> 4)
			lane := byte(value >> uint(8*(size-1-i)))
			data = data<<8 | uint64(p.floppy.access(register, write, lane, now))
		}
		p.setIRQ(c, 19, p.floppy.interrupt())
		return data, true
	}
	if offset >= 0x16000 && offset < 0x18000 && size == 1 {
		data, err := p.cuda.access(c.m.TB()/512, byte(offset>>9&15), write, byte(value))
		if err != nil {
			c.Stop("device", err.Error())
			c.fault = true
			return 0, true
		}
		p.updateCUDAIRQ(c)
		return uint64(data), true
	}
	lane := int(offset & 3)
	if lane+size > 4 {
		return 0, false
	}
	word := offset &^ 3
	var reg *uint32
	var ack *heathrowIRQBank
	var irq bool
	switch {
	case word >= 0x10 && word < 0x30:
		bank := &p.irq[(word-0x10)/16]
		switch word & 0x0f {
		case 0:
			return paddingtonRead(bank.events&bank.mask, lane, size), true
		case 4:
			reg, irq = &bank.mask, true
		case 8:
			ack, irq = bank, true
		case 12:
			return paddingtonRead(bank.levels, lane, size), true
		}
	case word == 0x34:
		reg = &p.mbcr
	case word == 0x38:
		reg = &p.fcr
	case word == 0x3c:
		reg = &p.aux
	case word < 0x1000:
		// Reserved words in the MacIO control page read as zero.
		return 0, true
	default:
		return 0, false
	}
	if write {
		var data [4]byte
		if reg != nil {
			binary.LittleEndian.PutUint32(data[:], *reg)
		}
		for i := range size {
			data[lane+i] = byte(value >> uint(8*(size-1-i)))
		}
		updated := binary.LittleEndian.Uint32(data[:])
		if ack != nil {
			if ack.mask&updated&paddingtonIRQEmulation != 0 {
				// The compatibility dispatcher clears events before reading the
				// live sources. Its global clear does not acknowledge DMA.
				ack.events = 0
			} else {
				ack.events &^= updated
				if ack == &p.irq[1] {
					dma := ack.levels & updated & paddingtonDMAIRQMask
					ack.levels &^= dma
					if ack.mask&paddingtonIRQEmulation != 0 {
						ack.events |= dma // Falling transitions also latch in this mode.
					}
				}
			}
		} else {
			*reg = updated
		}
		if irq {
			p.updateIRQ(c)
		}
	}
	if reg == nil {
		return 0, true
	}
	return paddingtonRead(*reg, lane, size), true
}

func (p *paddington) accessSCC(c *CPU, port uint64, write bool, value byte) (uint64, bool) {
	data := [1]byte{value}
	var output io.Writer = io.Discard
	if p.serial != nil {
		output = p.serial
	}
	err := p.scc.Access(port, data[:], write, output)
	if p.serial != nil {
		p.setIRQ(c, 15, p.scc.Interrupt())
	}
	return uint64(data[0]), err == nil
}

func (p *paddington) poll(c *CPU) error {
	if p.serial != nil && p.serial.HasInput() {
		var data [64]byte
		if room := min(len(data), p.scc.ReceiveCapacity()); room > 0 {
			n, _ := p.serial.ReadAvailable(data[:room])
			p.scc.Receive(data[:n])
			p.setIRQ(c, 15, p.scc.Interrupt())
		}
	}
	now := c.m.TB() / 512
	if p.mesh.selectionAt != 0 {
		p.mesh.advance(now)
		p.setIRQ(c, 12, p.mesh.interrupt())
	}
	if p.floppy.timerAt != 0 || p.floppy.stepAt != 0 {
		p.floppy.advance(now)
		p.setIRQ(c, 19, p.floppy.interrupt())
	}
	p.cuda.advance(now)
	p.updateCUDAIRQ(c)
	for i := range p.dma {
		channel := &p.dma[i]
		if channel.registers[1]&dbdmaActive == 0 {
			continue
		}
		var sound *burgundy
		var serial dbdmaSerial
		switch i {
		case 4:
			serial.transmit = p.transmitSerialDMA
		case 5:
			serial.receive = p.scc.ReceiveDMA
		case 8, 9:
			sound = &p.sound
		}
		interrupt, err := channel.poll(c.m, sound, serial, now)
		if err != nil {
			return fmt.Errorf("Paddington DMA channel %d: %w", i, err)
		}
		if interrupt {
			p.setIRQ(c, i, true)
		}
		if serial.receive != nil || serial.transmit != nil {
			p.setIRQ(c, 15, p.scc.Interrupt())
		}
	}
	return nil
}

func (p *paddington) transmitSerialDMA(data []byte) (int, error) {
	var output io.Writer
	if p.serial != nil {
		output = p.serial
	}
	return p.scc.TransmitDMA(data, output)
}

func (p *paddington) serialConsole() (*channel.Memory, error) {
	if p.operator == nil {
		guest, operator, err := channel.NewMemoryPair(1 << 20)
		if err != nil {
			return nil, err
		}
		p.serial, p.operator = guest, operator
		p.scc.SetConnected()
	}
	return p.operator, nil
}

func (p *paddington) updateCUDAIRQ(c *CPU) {
	p.setIRQ(c, 18, p.cuda.via.Interrupt())
}

func (p *paddington) setIRQ(c *CPU, line int, level bool) {
	mask := uint32(1) << line
	bank := &p.irq[1]
	previous := bank.levels&mask != 0
	if previous == level {
		return
	}
	// In emulation mode Mac OS acknowledges a latched transition before
	// its deferred handler clears the peripheral. The live pins remain
	// readable separately so the interrupt dispatcher can identify them.
	if bank.mask&paddingtonIRQEmulation != 0 || level && mask&paddingtonLevelMask == 0 {
		bank.events |= mask
	}
	if level {
		bank.levels |= mask
	} else {
		bank.levels &^= mask
	}
	p.updateIRQ(c)
}

func paddingtonRead(value uint32, lane, size int) uint64 {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	return loadBE(data[lane:], size)
}

func (p *paddington) updateIRQ(c *CPU) {
	low, high := p.irq[1], p.irq[0]
	pending := low.events
	if low.mask&paddingtonIRQEmulation == 0 {
		pending |= low.levels & paddingtonLevelMask
	}
	active := high.events&high.mask != 0 || pending&low.mask != 0
	primary := c.m.CPUs[0]
	if active != primary.external {
		primary.SetExternalInterrupt(active)
	}
}
