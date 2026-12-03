// Package sunsc models the Sun SCSI host adapter used on Multibus and VME.
package sunsc

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/scsi"
)

// The high ICR bits reflect SCSI bus signals; the low six are output latches.
const (
	busy         = 0x40
	request      = 0x800
	interrupt    = 0x1000
	commandPhase = 0x200
	statusPhase  = 0x300
	messagePhase = 0x700
)

type Controller struct {
	disk                 scsi.Disk
	phase, control       uint16
	data, status, vector byte
	dma                  uint32
	count                uint16
	cdb                  [6]byte
	received             int
	dmaCycle             func(uint32, []byte, cpu.Access) error
}

func New(media block.Device, dma func(uint32, []byte, cpu.Access) error) (*Controller, error) {
	disk, err := scsi.NewDisk(media, scsi.DiskIdentity{})
	if err != nil {
		return nil, err
	}
	return &Controller{disk: disk, dmaCycle: dma}, nil
}

func Check(offset uint64, size int) error {
	switch {
	case size == 1 && (offset == 0 || offset == 2 || offset == 4 || offset == 5 || offset == 12 || offset == 13 || offset == 15),
		size == 2 && (offset == 0 || offset == 4 || offset == 8 || offset == 10 || offset == 12),
		size == 4 && offset == 8:
		return nil
	}
	return fmt.Errorf("sunsc: unsupported adapter register %#x size %d", offset, size)
}

func (b *Controller) Interrupt() bool {
	return b.control&1 != 0 && (b.phase == statusPhase || b.phase == messagePhase)
}
func (b *Controller) Vector() byte { return b.vector }

func (b *Controller) Read(offset uint64, p []byte) error {
	if err := Check(offset, len(p)); err != nil {
		return err
	}
	switch offset {
	case 0:
		p[0] = b.data
		if len(p) == 2 {
			p[1] = 0xff // upper-byte data register on a 16-bit VME cycle
		}
	case 2:
		switch b.phase {
		case statusPhase:
			p[0] = b.status
			b.phase = messagePhase
		case messagePhase:
			p[0] = 0
			b.phase = 0
		default:
			return fmt.Errorf("sunsc: status read in phase %#x", b.phase)
		}
	case 4, 5:
		signals := b.control
		if b.phase != 0 {
			signals |= busy | request | b.phase
		}
		if b.phase == statusPhase || b.phase == messagePhase {
			signals |= interrupt
		}
		if len(p) == 2 {
			binary.BigEndian.PutUint16(p, signals)
		} else if offset == 4 {
			p[0] = byte(signals >> 8)
		} else {
			p[0] = byte(signals)
		}
	case 8:
		if len(p) == 4 {
			binary.BigEndian.PutUint32(p, b.dma)
		} else {
			binary.BigEndian.PutUint16(p, uint16(b.dma>>16))
		}
	case 10:
		binary.BigEndian.PutUint16(p, uint16(b.dma))
	case 12:
		if len(p) == 1 {
			p[0] = byte(b.count >> 8)
		} else {
			binary.BigEndian.PutUint16(p, b.count)
		}
	case 13:
		p[0] = byte(b.count)
	case 15:
		p[0] = b.vector
	}
	return nil
}
func (b *Controller) Write(offset uint64, p []byte) error {
	if err := Check(offset, len(p)); err != nil {
		return err
	}
	switch offset {
	case 0:
		b.data = p[0]
	case 2:
		if b.phase != commandPhase {
			return fmt.Errorf("sunsc: command write in phase %#x", b.phase)
		}
		b.cdb[b.received] = p[0]
		if b.received == 5 {
			if err := b.transfer(); err != nil {
				return err
			}
			b.received = 0
			b.phase = statusPhase
		} else {
			b.received++
		}
	case 4, 5:
		if len(p) == 1 && offset == 4 {
			return nil // status signals occupy the read-only upper byte
		}
		control := uint16(p[len(p)-1]) & 0x3f
		if control&0x10 != 0 {
			b.phase = 0
			b.received = 0
			b.status = 0
		} else if b.control&0x20 == 0 && control&0x20 != 0 && b.data == 1 && b.phase == 0 {
			b.phase = commandPhase
			b.received = 0
		}
		b.control = control
	case 8:
		if len(p) == 4 {
			b.dma = binary.BigEndian.Uint32(p) & 0xfffff
		} else {
			b.dma = b.dma&0xffff | uint32(binary.BigEndian.Uint16(p)&15)<<16
		}
	case 10:
		b.dma = b.dma&0xf0000 | uint32(binary.BigEndian.Uint16(p))
	case 12:
		if len(p) == 1 {
			b.count = b.count&0xff | uint16(p[0])<<8
		} else {
			b.count = binary.BigEndian.Uint16(p)
		}
	case 13:
		b.count = b.count&0xff00 | uint16(p[0])
	case 15:
		b.vector = p[0]
	}
	return nil
}
func (b *Controller) transfer() error {
	length := int(^b.count)
	addr := b.dma
	if int(b.dma)+length > 1<<20 {
		return fmt.Errorf("sunsc: DMA crosses Multibus window")
	}
	if b.cdb[0]>>5 != 0 {
		return fmt.Errorf("sunsc: unsupported SCSI command group %02x", b.cdb[0])
	}
	// Six-byte CDBs encode the logical unit in the top three bits of byte 1.
	// The sole disk is at target zero, logical unit zero.
	if b.cdb[1]>>5 != 0 {
		if b.cdb[0] != 3 {
			b.status = 2
			return nil
		}
		// REQUEST SENSE on an unsupported LUN reports ILLEGAL REQUEST,
		// LOGICAL UNIT NOT SUPPORTED. SCSI-1 allocation zero means 4 bytes.
		n := int(b.cdb[4])
		if n == 0 {
			n = 4
		}
		sense := scsi.CheckCondition(5, 0x25, 0).Sense
		n = min(length, n, len(sense))
		if n > 0 {
			if b.control&2 == 0 {
				return fmt.Errorf("sunsc: sense read with DMA disabled")
			}
			if err := b.dmaCycle(addr, sense[:n], cpu.Write); err != nil {
				return err
			}
		}
		b.dma = (b.dma + uint32(n)) & 0xfffff
		b.count += uint16(n)
		b.status = 0
		return nil
	}
	var out []byte
	if b.cdb[0] == 0x0a {
		if b.control&2 == 0 {
			return fmt.Errorf("sunsc: write with DMA disabled")
		}
		out = make([]byte, length)
		if err := b.dmaCycle(addr, out, cpu.Read); err != nil {
			return err
		}
	}
	cmd, err := b.disk.Prepare(0, b.cdb[:], out)
	if err != nil {
		return err
	}
	result := cmd.Result()
	if len(result.Data) > length {
		return fmt.Errorf("sunsc: SCSI response exceeds DMA count")
	}
	if len(result.Data) > 0 {
		if b.control&2 == 0 {
			return fmt.Errorf("sunsc: read with DMA disabled")
		}
		if err := b.dmaCycle(addr, result.Data, cpu.Write); err != nil {
			return err
		}
	}
	if err := cmd.Complete(); err != nil {
		return err
	}
	b.status = cmd.Result().Status
	if b.status == 0 {
		n := len(out) + len(result.Data)
		b.dma = (b.dma + uint32(n)) & 0xfffff
		b.count += uint16(n)
	}
	return nil
}
