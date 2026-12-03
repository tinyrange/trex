// Package sunsi models the VME Sun SCSI-3 host adapter. The NCR 5380
// register and REQ/ACK interface follows the May 1985 NCR design manual.
package sunsi

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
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

type Controller struct {
	disk scsi.Disk
	dma  func(uint32, []byte, cpu.Access) error
	// The VME interface presents multi-byte DMA registers in big-endian order.
	board                                         [36]byte
	output, initiator, mode, target, selectEnable byte
	phase, scsiStatus, lun                        byte
	selected, irq, endDMA                         bool
	dmaStart                                      bool
	cdb                                           []byte
	buffer                                        []byte
	position                                      int
	cmd                                           *scsi.DiskCommand
	message, extendedLeft                         byte
	extendedLength                                bool
}

func New(media block.Device, dma func(uint32, []byte, cpu.Access) error) (*Controller, error) {
	d, err := scsi.NewDisk(media, scsi.DiskIdentity{Vendor: "TREX", Product: "VME SCSI DISK", Revision: "1.0"})
	if err != nil {
		return nil, err
	}
	return &Controller{disk: d, dma: dma}, nil
}
func (c *Controller) Vector() byte    { return c.board[31] }
func (c *Controller) Interrupt() bool { return c.irq && c.board[25]&4 != 0 }
func (c *Controller) reset() {
	c.selected, c.irq, c.endDMA, c.dmaStart = false, false, false, false
	c.phase, c.mode, c.initiator, c.target, c.lun = 0, 0, 0, 0, 0
	c.cmd, c.buffer, c.cdb = nil, nil, nil
	c.message, c.extendedLeft, c.extendedLength = 0, 0, false
}

func (c *Controller) Check(off uint64, n int) error {
	if n < 1 || n > 4 || off+uint64(n) > uint64(len(c.board)) || off < 8 && n != 1 && n != 2 {
		return fmt.Errorf("sunsi: register %#x width %d", off, n)
	}
	return nil
}
func (c *Controller) data() byte {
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

func (c *Controller) chipRead(off uint64) byte {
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
		if c.endDMA {
			v |= 0x80
		}
		return v
	case 7:
		c.irq = false
	}
	return 0
}
func (c *Controller) Read(off uint64, p []byte) error {
	if err := c.Check(off, len(p)); err != nil {
		return err
	}
	csr := uint16(0x1400) | uint16(c.board[25]&63)
	if c.irq {
		csr |= 0x0200
	}
	for i := range p {
		a := off + uint64(i)
		switch {
		case a < 8:
			p[i] = c.chipRead(a)
		case a == 24:
			p[i] = byte(csr >> 8)
		case a == 25:
			p[i] = byte(csr)
		default:
			p[i] = c.board[a]
		}
	}
	return nil
}

func (c *Controller) Write(off uint64, p []byte) error {
	if err := c.Check(off, len(p)); err != nil {
		return err
	}
	for i, v := range p {
		a := off + uint64(i)
		if a < 8 {
			if err := c.chipWrite(a, v); err != nil {
				return err
			}
		} else if a == 25 {
			if v&1 == 0 {
				c.reset()
			}
			c.board[a] = v & 63
		} else {
			c.board[a] = v
		}
	}
	return c.tryDMA()
}
func (c *Controller) chipWrite(off uint64, v byte) error {
	switch off {
	case 0:
		c.output = v
	case 1:
		old := c.initiator
		if v&0x80 != 0 {
			c.reset()
		}
		c.initiator = v
		if !c.selected && v&0x0c == 4 && c.output&1 != 0 {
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
			c.endDMA, c.dmaStart = false, false
		}
	case 3:
		c.target = v
	case 4:
		c.selectEnable = v
	case 5, 7:
		c.dmaStart = true
	}
	return nil
}

func (c *Controller) ack() error {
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
			return fmt.Errorf("sunsi: unsupported command %#x", c.cdb[0])
		}
		if len(c.cdb) == length {
			return c.beginCommand()
		}
	case dataOut, dataIn:
		if c.position >= len(c.buffer) {
			return fmt.Errorf("sunsi: data handshake beyond transfer")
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
func (c *Controller) beginCommand() error {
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
			return fmt.Errorf("sunsi: excessive outbound transfer %d", n)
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

func (c *Controller) finishCommand() error {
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

func (c *Controller) tryDMA() error {
	if !c.selected || !c.dmaStart || c.board[25]&16 == 0 || c.mode&2 == 0 || c.phase > dataIn {
		return nil
	}
	addr := binary.BigEndian.Uint32(c.board[8:])
	count := binary.BigEndian.Uint32(c.board[12:]) & 0xffffff
	if count == 0 {
		return nil
	}
	n := min(int(count), len(c.buffer)-c.position)
	access := cpu.Write
	if c.phase == dataOut {
		access = cpu.Read
	}
	if c.phase == dataOut != (c.board[25]&8 != 0) {
		return fmt.Errorf("sunsi: DMA direction differs from target phase")
	}
	if err := c.dma(addr&0xfffff, c.buffer[c.position:c.position+n], access); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(c.board[8:], addr+uint32(n))
	left := count - uint32(n)
	binary.BigEndian.PutUint32(c.board[12:], left)
	binary.BigEndian.PutUint16(c.board[22:], uint16(left))
	binary.BigEndian.PutUint16(c.board[32:], uint16(left>>16))
	c.position += n
	c.dmaStart = false
	if c.position == len(c.buffer) {
		if err := c.finishCommand(); err != nil {
			return err
		}
	}
	c.irq, c.endDMA = true, left == 0
	return nil
}
