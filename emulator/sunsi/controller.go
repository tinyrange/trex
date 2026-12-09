// Package sunsi models the VME Sun SCSI-3 host adapter.
package sunsi

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/ncr5380"
	"github.com/tinyrange/trex/scsi"
)

type Controller struct {
	chip *ncr5380.Chip
	dma  func(uint32, []byte, cpu.Access) error
	// The VME interface presents multi-byte DMA registers in big-endian order.
	board [36]byte
}

func New(media block.Device, dma func(uint32, []byte, cpu.Access) error) (*Controller, error) {
	chip, err := ncr5380.New(media, scsi.DiskIdentity{Vendor: "TREX", Product: "VME SCSI DISK", Revision: "1.0"}, 0)
	if err != nil {
		return nil, err
	}
	return &Controller{chip: chip, dma: dma}, nil
}
func (c *Controller) Vector() byte    { return c.board[31] }
func (c *Controller) Interrupt() bool { return c.chip.Interrupt() && c.board[25]&4 != 0 }
func (c *Controller) Check(off uint64, n int) error {
	if n < 1 || n > 4 || off+uint64(n) > uint64(len(c.board)) || off < 8 && n != 1 && n != 2 {
		return fmt.Errorf("sunsi: register %#x width %d", off, n)
	}
	return nil
}
func (c *Controller) Read(off uint64, p []byte) error {
	if err := c.Check(off, len(p)); err != nil {
		return err
	}
	csr := uint16(0x1400) | uint16(c.board[25]&63)
	if c.chip.Interrupt() {
		csr |= 0x0200
	}
	for i := range p {
		a := off + uint64(i)
		switch {
		case a < 8:
			p[i] = c.chip.ReadRegister(a)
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
			if err := c.chip.WriteRegister(a, v); err != nil {
				return err
			}
		} else if a == 25 {
			if v&1 == 0 {
				c.chip.Reset()
			}
			c.board[a] = v & 63
		} else {
			c.board[a] = v
		}
	}
	return c.tryDMA()
}
func (c *Controller) tryDMA() error {
	if c.board[25]&16 == 0 {
		return nil
	}
	addr := binary.BigEndian.Uint32(c.board[8:])
	count := binary.BigEndian.Uint32(c.board[12:]) & 0xffffff
	send := c.board[25]&8 != 0
	access := cpu.Write
	if send {
		access = cpu.Read
	}
	n, err := c.chip.DMA(int(count), send, func(payload []byte) error {
		return c.dma(addr&0xfffff, payload, access)
	})
	if n == 0 {
		return err
	}
	binary.BigEndian.PutUint32(c.board[8:], addr+uint32(n))
	left := count - uint32(n)
	binary.BigEndian.PutUint32(c.board[12:], left)
	binary.BigEndian.PutUint16(c.board[22:], uint16(left))
	binary.BigEndian.PutUint16(c.board[32:], uint16(left>>16))
	return err
}
