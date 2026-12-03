package vax

import (
	"io"

	"github.com/tinyrange/trex/storage"
)

const mbaBase = nexusBase + 8*8192
const (
	rpTracks    = 19
	rpSectors   = 22
	rpCylinders = 815
)

type massbus struct {
	media                              storage.Reader
	writer                             io.WriterAt
	control, status, va, count         uint32
	pages                              [256]uint32
	command, cylinder, address, offset uint32
	valid                              bool
	attention, irq                     bool
	reads, lastLBN                     uint32
}

func (b *massbus) read(reg uint32) uint32 {
	if reg >= 0x480 && reg < 0x800 {
		b.status |= 0x40000
		return b.status & 0xffff0000
	}
	if reg >= 0x800 && reg < 0xc00 {
		return b.pages[(reg-0x800)/4]
	}
	switch reg {
	case 0:
		return 0x20
	case 4:
		return b.control
	case 8:
		return b.status
	case 12:
		return b.va
	case 16:
		return b.count | (b.count << 16)
	case 0x400:
		return 0x800 | b.command
	case 0x404:
		status := uint32(0x1180)
		if b.writer == nil {
			status |= 0x800
		}
		if b.valid {
			status |= 0x40
		}
		if b.attention {
			status |= 1 << 15
		}
		return status // online, write-locked, present and ready
	case 0x410:
		if b.attention {
			return 1
		}
		return 0
	case 0x408, 0x430, 0x434, 0x438, 0x43c:
		return 0 // no drive errors or pending attention
	case 0x414:
		return b.address
	case 0x418:
		return 0o20022 // RP06
	case 0x420:
		return 0o21
	case 0x424:
		return b.offset
	case 0x428, 0x42c:
		return b.cylinder
	}
	stop("unsupported MASSBUS register read offset %#x", reg)
	return 0
}
func (b *massbus) write(m *Machine, reg, v uint32) {
	if reg >= 0x480 && reg < 0x800 {
		b.status |= 0x40000
		return
	}
	if reg >= 0x800 && reg < 0xc00 {
		b.pages[(reg-0x800)/4] = v & 0x801fffff
		return
	}
	switch reg {
	case 4:
		if v&1 != 0 {
			*b = massbus{media: b.media, writer: b.writer, reads: b.reads, lastLBN: b.lastLBN}
		}
		b.control = v & 14
	case 8:
		b.status &^= v
	case 12:
		b.va = v & 0x1ffff
	case 16:
		b.count = v & 0xffff
	case 0x410:
		if v&1 != 0 {
			b.attention = false
		}
	case 0x414:
		b.address = v & 0x1f1f
	case 0x424:
		b.offset = v & 0xffff
	case 0x428:
		b.cylinder = v & 0x3ff
	case 0x400:
		b.command = v & 0x3e
		if v&1 == 0 {
			return
		}
		switch b.command >> 1 {
		case 0, 4, 5: // NOP, clear errors, release
		case 8:
			b.address, b.cylinder, b.offset = 0, 0, 0
			b.valid = true
		case 9:
			b.valid = true
		case 2, 3, 0o14: // seek, recalibrate, rotational search
			if b.command>>1 == 3 {
				b.cylinder = 0
			}
			b.attention = true
			b.status |= 0x10000
			b.irq = b.control&4 != 0
		case 0o24, 0o30, 0o34:
			b.transfer(m, b.command>>1)
		default:
			stop("unsupported RP06 function %#o", b.command>>1)
		}
	default:
		stop("unsupported MASSBUS register write offset %#x value %#x", reg, v)
	}
}
func (b *massbus) transfer(m *Machine, function uint32) {
	write, check := function == 0o30, function == 0o24
	track, sector := b.address>>8, b.address&31
	if b.cylinder >= rpCylinders || track >= rpTracks || sector >= rpSectors {
		stop("invalid RP06 disk address cylinder=%d track=%d sector=%d", b.cylinder, track, sector)
	}
	lbn := (b.cylinder*rpTracks+track)*rpSectors + sector
	size := 0x10000 - b.count
	data := make([]byte, size)
	if write && b.writer == nil {
		stop("write to read-only RP06")
	}
	if !write {
		if err := readFullAt(b.media, data, int64(lbn)*512); err != nil {
			stop("RP06 read LBN %d: %v", lbn, err)
		}
	}
	for n := uint32(0); n < size; {
		offset := b.va & 511
		page := b.pages[(b.va>>9)&255]
		addr := (page&0x1fffff)*512 + offset
		if page>>31 == 0 || uint64(addr)+512-uint64(offset) > uint64(len(m.RAM)) {
			b.status |= 0x1010
			return
		}
		chunk := min(512-offset, size-n)
		if write {
			copy(data[n:n+chunk], m.RAM[addr:addr+chunk])
		} else if check {
			for j := uint32(0); j < chunk; j++ {
				if m.RAM[addr+j] != data[n+j] {
					b.va = (b.va + j) & 0x1ffff
					b.count = (b.count + j) & 0xffff
					b.status |= 0x1000 | (0x200 << ((addr + j) & 1))
					b.irq = b.control&4 != 0
					return
				}
			}
		} else {
			copy(m.RAM[addr:addr+chunk], data[n:n+chunk])
		}
		n += chunk
		b.va = (b.va + chunk) & 0x1ffff
		b.count = (b.count + chunk) & 0xffff
	}
	if write {
		n, err := b.writer.WriteAt(data, int64(lbn)*512)
		if n != len(data) || err != nil {
			stop("RP06 write LBN %d: %v", lbn, err)
		}
	}
	next := lbn + (size+511)/512
	b.cylinder = next / (rpTracks * rpSectors)
	b.address = (next/rpSectors%rpTracks)<<8 | next%rpSectors
	b.status |= 0x2000
	b.irq = b.control&4 != 0
	if !write {
		b.reads++
	}
	b.lastLBN = lbn
}
