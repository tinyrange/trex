// Package ncr5380 implements the NCR initiator registers and SCSI REQ/ACK
// data phases independently of board-specific register wiring and DMA.
package ncr5380

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
)

const (
	dataOut = 0
	dataIn  = 1
	command = 2
	status  = 3
	msgOut  = 6
	msgIn   = 7
)

type Chip struct {
	disk                                          scsi.Disk
	targetMask                                    byte
	output, initiator, mode, target, selectEnable byte
	phase, scsiStatus, lun                        byte
	selected, irq, endDMA                         bool
	dmaStart, sendLatchReady                      bool
	cdb                                           []byte
	buffer                                        []byte
	position                                      int
	cmd                                           *scsi.DiskCommand
	message, extendedLeft                         byte
	extendedLength                                bool
}

// New attaches one SCSI block target. A nil medium leaves the bus empty
// while preserving the initiator's register interface.
func New(media block.Device, identity scsi.DiskIdentity, targetID uint8) (*Chip, error) {
	if targetID > 6 {
		return nil, fmt.Errorf("ncr5380: invalid target ID %d", targetID)
	}
	c := &Chip{}
	if media == nil {
		return c, nil
	}
	var err error
	c.disk, err = scsi.NewDisk(media, identity)
	if err != nil {
		return nil, err
	}
	c.targetMask = 1 << targetID
	return c, nil
}

func (c *Chip) Interrupt() bool { return c.irq }

func (c *Chip) Reset() {
	c.selected, c.irq, c.endDMA, c.dmaStart, c.sendLatchReady = false, false, false, false, false
	c.phase, c.mode, c.initiator, c.target, c.lun = 0, 0, 0, 0, 0
	c.cmd, c.buffer, c.cdb = nil, nil, nil
	c.message, c.extendedLeft, c.extendedLength = 0, 0, false
}

func (c *Chip) data() byte {
	if !c.selected || c.initiator&1 != 0 {
		return c.output
	}
	switch c.phase {
	case dataIn:
		if c.position < len(c.buffer) {
			return c.buffer[c.position]
		}
	case status:
		return c.scsiStatus
	case msgIn:
		return c.message
	}
	return 0
}

func (c *Chip) ReadRegister(off uint64) byte {
	switch off {
	case 0, 6:
		return c.data()
	case 1:
		v := c.initiator & 0x9f
		if c.mode&1 != 0 {
			v |= 0x40
		}
		return v
	case 2:
		return c.mode
	case 3:
		return c.target
	case 4:
		v := c.initiator&0x80 | ((c.initiator & 4) >> 1)
		if c.initiator&8 != 0 || c.selected || c.mode&1 != 0 {
			v |= 0x40
		}
		if c.selected && c.initiator&4 == 0 {
			v |= c.phase << 2
			if c.initiator&16 == 0 {
				v |= 0x20
			}
		}
		return v
	case 5:
		v := c.initiator&2 | (c.initiator&16)>>4
		if c.irq {
			v |= 0x10
		}
		if c.target&7 == c.phase {
			v |= 8
		}
		if c.sendLatchReady || c.dmaStart && c.mode&2 != 0 && c.selected && c.phase <= dataIn &&
			c.target&7 == c.phase && c.initiator&0x14 == 0 {
			v |= 0x40 // DMA request during a matching data phase
		}
		if c.endDMA {
			v |= 0x80
		}
		return v
	case 7:
		c.irq = false
	}
	return 0
}
func (c *Chip) WriteRegister(off uint64, v byte) error {
	switch off {
	case 0:
		c.output = v
	case 1:
		old := c.initiator
		if v&0x80 != 0 {
			c.Reset()
		}
		c.initiator = v
		if !c.selected && v&0x0c == 4 && c.output&c.targetMask != 0 {
			c.selected = true
			c.cdb = c.cdb[:0]
			c.lun, c.message, c.extendedLeft = 0, 0, 0
			c.extendedLength = false
			c.phase = command
			if v&2 != 0 {
				c.phase = msgOut
			}
		}
		if c.selected && v&4 == 0 && old&16 == 0 && v&16 != 0 {
			if err := c.ack(); err != nil {
				return err
			}
		}
		if c.selected && v&20 == 0 && c.mode&2 != 0 && c.target&7 != c.phase {
			c.irq = true
		}
	case 2:
		c.mode = v
		if v&2 == 0 {
			c.endDMA, c.dmaStart, c.sendLatchReady = false, false, false
		}
	case 3:
		c.target = v
	case 4:
		c.selectEnable = v
	case 5, 6, 7:
		c.dmaStart, c.sendLatchReady = true, false
	}
	return nil
}

func (c *Chip) ack() error {
	switch c.phase {
	case msgOut:
		switch {
		case c.extendedLength:
			c.extendedLeft = c.output
			c.extendedLength = false
		case c.extendedLeft > 0:
			c.extendedLeft--
			if c.extendedLeft == 0 {
				c.phase, c.message = msgIn, 7
			}
		case c.output == 1:
			c.extendedLength = true
		case c.output&0x80 != 0:
			c.lun = c.output & 7
			if c.initiator&2 == 0 {
				c.phase = command
			}
		default:
			c.phase, c.message = msgIn, 7
		}
	case command:
		c.cdb = append(c.cdb, c.output)
		length := [8]int{6, 10, 10, 0, 16, 12, 0, 0}[c.cdb[0]>>5]
		if length == 0 {
			return fmt.Errorf("ncr5380: unsupported command %#x", c.cdb[0])
		}
		if len(c.cdb) == length {
			return c.beginCommand()
		}
	case dataOut, dataIn:
		if c.position >= len(c.buffer) {
			return fmt.Errorf("ncr5380: data handshake beyond transfer")
		}
		if c.phase == dataOut {
			c.buffer[c.position] = c.output
		}
		c.position++
		if c.position == len(c.buffer) {
			return c.finishCommand()
		}
	case status:
		c.phase, c.message = msgIn, 0
	case msgIn:
		if c.message != 0 {
			c.phase, c.message = command, 0
		} else {
			c.selected = false
			if c.mode&4 != 0 {
				c.irq = true
			}
		}
	}
	return nil
}
func (c *Chip) beginCommand() error {
	c.buffer, c.cmd, c.position, c.scsiStatus = nil, nil, 0, 0
	if c.lun != 0 || len(c.cdb) == 6 && c.cdb[1]>>5 != 0 {
		c.phase, c.scsiStatus = status, 2
		if c.cdb[0] == 3 {
			s := scsi.CheckCondition(5, 0x25, 0).Sense
			c.buffer = append([]byte(nil), s[:min(len(s), int(c.cdb[4]))]...)
			c.scsiStatus = 0
			if len(c.buffer) > 0 {
				c.phase = dataIn
			}
		}
		return nil
	}
	var n int
	switch c.cdb[0] {
	case 0x0a:
		n = int(c.cdb[4])
		if n == 0 {
			n = 256
		}
		n *= 512
	case 0x2a:
		n = int(binary.BigEndian.Uint16(c.cdb[7:])) * 512
	case 0x15:
		n = int(c.cdb[4])
	case 0x55:
		n = int(binary.BigEndian.Uint16(c.cdb[7:]))
	}
	if n > 0 {
		if n > 8<<20 {
			return fmt.Errorf("ncr5380: excessive outbound transfer %d", n)
		}
		c.phase, c.buffer = dataOut, make([]byte, n)
		return nil
	}
	cmd, err := c.disk.Prepare(0, c.cdb, nil)
	if err != nil {
		return err
	}
	c.cmd = cmd
	c.buffer = cmd.Result().Data
	if len(c.buffer) != 0 {
		c.phase = dataIn
		return nil
	}
	return c.finishCommand()
}

func (c *Chip) finishCommand() error {
	if c.phase == dataOut && c.cmd == nil {
		cmd, err := c.disk.Prepare(0, c.cdb, c.buffer)
		if err != nil {
			return err
		}
		c.cmd = cmd
	}
	if c.cmd != nil {
		if err := c.cmd.Complete(); err != nil {
			return err
		}
		c.scsiStatus = c.cmd.Result().Status
	}
	c.cmd = nil
	c.phase = status
	return nil
}

// DMA passes an active data phase to board-specific DMA without imposing an
// address map. The transfer callback sees the direction and the active bytes.
func (c *Chip) DMA(count int, send bool, transfer func([]byte) error) (int, error) {
	if !c.selected || !c.dmaStart || c.mode&2 == 0 || c.phase > dataIn || count <= 0 {
		return 0, nil
	}
	if (c.phase == dataOut) != send {
		return 0, fmt.Errorf("ncr5380: DMA direction differs from target phase")
	}
	n := min(count, len(c.buffer)-c.position)
	if err := transfer(c.buffer[c.position : c.position+n]); err != nil {
		return 0, err
	}
	c.position += n
	c.dmaStart = false
	if c.position == len(c.buffer) {
		if err := c.finishCommand(); err != nil {
			return n, err
		}
	}
	c.irq, c.endDMA = true, count == n
	return n, nil
}

// PseudoRead and PseudoWrite acknowledge one data byte for each host access.
func (c *Chip) PseudoRead() (byte, error) {
	if !c.selected || c.mode&2 == 0 || c.phase != dataIn {
		return 0, fmt.Errorf("ncr5380: pseudo-DMA read without a data-in request")
	}
	value := c.data()
	return value, c.ack()
}

func (c *Chip) PseudoWrite(value byte) error {
	if !c.selected || c.mode&2 == 0 || c.phase != dataOut {
		return fmt.Errorf("ncr5380: pseudo-DMA write without a data-out request")
	}
	c.output = value
	if err := c.ack(); err != nil {
		return err
	}
	// An initiator send can leave DRQ asserted after the target changes
	// phase. It signals that the output latch has accepted the final byte,
	// and the host clears it by ending DMA (NCR5380 design manual §10.5).
	c.sendLatchReady = c.phase != dataOut
	return nil
}
