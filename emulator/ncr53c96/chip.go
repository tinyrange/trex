// Package ncr53c96 implements the NCR 53C96 SCSI initiator's FIFO,
// command sequencer, and DMA interface.
package ncr53c96

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
)

const (
	phaseOut     = 0
	phaseIn      = 1
	phaseCommand = 2
	phaseStatus  = 3
	phaseMsgOut  = 6
	phaseMsgIn   = 7

	irqComplete   = 0x08
	irqService    = 0x10
	irqDisconnect = 0x20
	irqIllegal    = 0x40
	irqReset      = 0x80
)

// Chip connects one direct-access device on an asynchronous SCSI bus.
type Chip struct {
	disk     *scsi.Disk
	targetID byte

	register [16]byte
	fifo     [16]byte
	length   int
	count    uint32

	selected  bool
	target    byte
	interrupt byte
	phase     byte
	step      byte
	status    byte
	lun       byte
	terminal  bool
	dma       bool
	attention bool
	received  bool
	countHigh bool
	dmaSelect byte

	cdb    []byte
	data   []byte
	offset int
}

func New(media block.Device, identity scsi.DiskIdentity, targetID byte) (*Chip, error) {
	if targetID >= 7 {
		return nil, fmt.Errorf("ncr53c96: invalid target ID %d", targetID)
	}
	c := &Chip{targetID: targetID}
	if media != nil {
		disk, err := scsi.NewDisk(media, identity)
		if err != nil {
			return nil, err
		}
		c.disk = &disk
	}
	c.Reset()
	return c, nil
}

func (c *Chip) Reset() {
	*c = Chip{disk: c.disk, targetID: c.targetID}
	c.register[9] = 2
}

func (c *Chip) Interrupt() bool { return c.interrupt != 0 }

func (c *Chip) DMARequest() bool { return c.dma }

func (c *Chip) push(value byte) {
	if c.length < len(c.fifo) {
		c.fifo[c.length] = value
		c.length++
	}
}

func (c *Chip) pop() byte {
	if c.length == 0 {
		return 0
	}
	value := c.fifo[0]
	c.length--
	copy(c.fifo[:], c.fifo[1:c.length+1])
	return value
}

func (c *Chip) ReadRegister(reg uint64) byte {
	switch reg {
	case 0:
		return byte(c.count)
	case 1:
		return byte(c.count >> 8)
	case 2:
		value := c.pop()
		if c.dma && c.dmaSelect == 0 && c.phase == phaseIn {
			c.fillDMAInput()
		}
		return value
	case 4:
		result := c.phase
		if c.Interrupt() {
			result |= 0x80
		}
		if c.terminal {
			result |= 0x10
		}
		return result
	case 5:
		irq := c.interrupt
		c.interrupt = 0
		return irq
	case 6:
		return c.step
	case 7:
		return byte(c.length)
	case 14:
		if c.countHigh {
			return byte(c.count >> 16)
		}
		return 0x12 // NCR 53C96 family/revision code.
	case 15:
		if c.length > 0 {
			return c.fifo[0]
		}
		return 0
	default:
		return c.register[reg]
	}
}

func (c *Chip) WriteRegister(reg uint64, value byte) error {
	switch reg {
	case 2:
		c.push(value)
		if c.dmaSelect != 0 {
			return c.serviceSelection(c.dmaSelect)
		}
	case 3:
		c.register[reg] = value
		if value&0x80 != 0 {
			c.count = uint32(c.register[0]) | uint32(c.register[1])<<8
			if c.register[11]&0x40 != 0 {
				c.count |= uint32(c.register[14]) << 16
			}
			if c.count == 0 {
				c.count = 1 << 16
				if c.register[11]&0x40 != 0 {
					c.count = 1 << 24
				}
			}
			c.terminal = false
		}
		return c.command(value)
	case 4:
		c.target = value & 7
	case 14:
		c.countHigh = true
		c.register[reg] = value
	default:
		c.register[reg] = value
	}
	return nil
}

func (c *Chip) disconnect() {
	c.selected, c.dma = false, false
	c.dmaSelect = 0
	c.phase, c.step, c.interrupt = phaseOut, 0, irqDisconnect
	c.cdb, c.data = nil, nil
}

func (c *Chip) command(value byte) error {
	switch value & 0x7f {
	case 0: // No operation. The DMA bit can reload the transfer counter.
	case 1:
		c.length = 0
	case 2:
		c.Reset()
	case 3:
		c.disconnect()
		c.interrupt = 0
		if c.register[8]&0x40 == 0 {
			c.interrupt = irqReset
		}
	case 0x10, 0x18:
		return c.transfer(value&0x80 != 0, value&0x7f == 0x18)
	case 0x11:
		if !c.selected || c.phase != phaseStatus {
			c.interrupt |= irqIllegal
			break
		}
		c.push(c.status)
		c.push(0) // COMMAND COMPLETE message.
		c.phase, c.received, c.interrupt = phaseMsgIn, true, irqComplete
	case 0x12:
		if c.phase == phaseMsgIn && c.received && c.status == 0xff {
			c.phase, c.received, c.interrupt = phaseCommand, false, irqService
		} else {
			c.disconnect()
		}
	case 0x1a:
		c.attention = true
	case 0x1b:
		c.attention = false
	case 0x41, 0x42, 0x43, 0x46:
		return c.selectTarget(value)
	case 0x44, 0x45: // Selection/reselection enable and disable.
	default:
		c.interrupt |= irqIllegal
	}
	return nil
}

func (c *Chip) selectTarget(value byte) error {
	if c.disk == nil || c.targetID != c.target {
		c.length = 0
		c.disconnect()
		return nil
	}
	c.selected, c.attention, c.received = true, false, false
	c.phase, c.step, c.lun, c.offset = phaseCommand, 3, 0, 0
	c.cdb, c.data = nil, nil
	command := value & 0x7f
	if command != 0x41 {
		c.phase = phaseMsgOut
	}
	if value&0x80 != 0 {
		c.dma, c.dmaSelect = true, command
	}
	return c.serviceSelection(command)
}

// A connected target accepts each command byte as soon as it enters the
// FIFO. The initiator can wait for FIFO empty before supplying a DMA tail.
func (c *Chip) serviceSelection(command byte) error {
	if c.phase == phaseMsgOut {
		if c.length == 0 {
			return nil
		}
		if ident := c.pop(); ident&0x80 != 0 {
			c.lun = ident & 7
		}
		c.phase = phaseCommand
		if command == 0x43 {
			c.step, c.interrupt = 1, irqComplete|irqService
			c.dma, c.dmaSelect = false, 0
			return nil
		}
	}
	if err := c.receiveCommand(); err != nil {
		return err
	}
	if c.phase != phaseCommand {
		c.step, c.interrupt = 4, irqComplete|irqService
		c.dma, c.dmaSelect = false, 0
	}
	return nil
}

func (c *Chip) receiveCommand() error {
	for c.length > 0 {
		c.cdb = append(c.cdb, c.pop())
		length := [8]int{6, 10, 10, 0, 16, 12, 0, 0}[c.cdb[0]>>5]
		if length == 0 {
			c.phase, c.status = phaseStatus, 2
			return nil
		}
		if len(c.cdb) == length {
			return c.beginCommand()
		}
	}
	return nil
}

func (c *Chip) beginCommand() error {
	c.status, c.offset = 0, 0
	if c.lun != 0 || len(c.cdb) == 6 && c.cdb[1]>>5 != 0 {
		c.phase, c.status = phaseStatus, 2
		if c.cdb[0] == 3 && c.cdb[4] != 0 {
			sense := scsi.CheckCondition(5, 0x25, 0).Sense
			c.data = sense[:min(len(sense), int(c.cdb[4]))]
			c.phase, c.status = phaseIn, 0
		}
		return nil
	}
	sectorSize := int(c.disk.Media().Geometry().LogicalBlockSize)
	var size int
	switch c.cdb[0] {
	case 0x0a:
		size = int(c.cdb[4])
		if size == 0 {
			size = 256
		}
		size *= sectorSize
	case 0x2a:
		size = int(binary.BigEndian.Uint16(c.cdb[7:])) * sectorSize
	case 0x15:
		size = int(c.cdb[4])
	case 0x55:
		size = int(binary.BigEndian.Uint16(c.cdb[7:]))
	}
	if size > 8<<20 {
		return fmt.Errorf("ncr53c96: outbound transfer exceeds 8 MiB")
	}
	if size > 0 {
		c.phase, c.data = phaseOut, make([]byte, size)
		return nil
	}
	result, err := c.disk.Execute(c.cdb, nil)
	if err != nil {
		return err
	}
	c.phase, c.status, c.data = phaseStatus, result.Status, result.Data
	if len(c.data) > 0 {
		c.phase = phaseIn
	}
	return nil
}

func (c *Chip) transfer(dma, pad bool) error {
	if !c.selected {
		c.interrupt |= irqIllegal
		return nil
	}
	switch c.phase {
	case phaseCommand:
		if err := c.receiveCommand(); err != nil {
			return err
		}
	case phaseMsgOut:
		for c.length > 0 {
			msg := c.pop()
			if msg&0x80 != 0 {
				c.lun = msg & 7
			} else if msg == 1 {
				// Asynchronous-only target rejects extended negotiation.
				c.phase, c.status, c.received = phaseMsgIn, 0xff, false
				c.length = 0
				break
			}
		}
		if c.phase == phaseMsgOut {
			c.phase = phaseCommand
		}
	case phaseMsgIn:
		c.push(7) // MESSAGE REJECT after unsupported negotiation.
		c.received = true
	case phaseIn, phaseOut:
		if dma && !pad {
			c.dma = true
			if c.phase == phaseIn {
				c.fillDMAInput()
			}
			return nil
		}
		for (c.phase == phaseIn && c.length < len(c.fifo)) || (c.phase == phaseOut && c.length > 0) {
			if c.phase == phaseIn {
				c.push(c.data[c.offset])
			} else {
				c.data[c.offset] = c.pop()
			}
			if err := c.advance(); err != nil {
				return err
			}
		}
	case phaseStatus:
		c.push(c.status)
		c.phase = phaseMsgIn
	}
	c.interrupt |= irqService
	return nil
}

// In asynchronous input, the transfer count follows the bytes accepted from
// the target into the chip FIFO. DRQ can therefore remain high at terminal
// count until the host drains the bytes already in the FIFO.
func (c *Chip) fillDMAInput() {
	for c.length < len(c.fifo) && c.count > 0 && c.offset < len(c.data) {
		c.push(c.data[c.offset])
		c.offset++
		c.count--
	}
	c.terminal = c.count == 0
	if c.length == 0 && (c.terminal || c.offset == len(c.data)) {
		c.dma = false
		if c.offset == len(c.data) {
			c.phase = phaseStatus
		}
		c.interrupt |= irqService
	}
}

func (c *Chip) advance() error {
	c.offset++
	if c.dma {
		c.count--
		c.terminal = c.count == 0
	}
	if c.offset == len(c.data) {
		if c.phase == phaseOut {
			result, err := c.disk.Execute(c.cdb, c.data)
			if err != nil {
				return err
			}
			c.status = result.Status
		}
		c.phase = phaseStatus
	}
	if c.dma && (c.phase == phaseStatus || c.terminal) {
		c.dma = false
		c.interrupt |= irqService
	}
	return nil
}

// DMARead acknowledges one byte on the chip's DMA port.
func (c *Chip) DMARead() (byte, error) {
	if !c.dma || c.phase != phaseIn {
		return 0xff, nil
	}
	value := c.pop()
	c.fillDMAInput()
	return value, nil
}

// DMAWrite acknowledges one outbound byte on the chip's DMA port.
func (c *Chip) DMAWrite(value byte) error {
	if !c.dma {
		return nil
	}
	if c.dmaSelect != 0 {
		c.push(value)
		c.count--
		c.terminal = c.count == 0
		c.dma = !c.terminal
		return c.serviceSelection(c.dmaSelect)
	}
	if c.phase != phaseOut {
		return nil
	}
	c.data[c.offset] = value
	return c.advance()
}
