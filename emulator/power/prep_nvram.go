package power

import (
	"encoding/binary"
	"time"

	"github.com/tinyrange/trex/emulator/uart16550"
)

// Indexed PReP NVRAM on the 40P ISA bus. Ports 74/75 latch the byte
// address and port 77 transfers data. Size selects the wired address bits.
type prepBoard struct {
	pciSCSI, pciISA prepPCI
	net             *prepNet // nil without a PCI Ethernet adapter
	pic             [2]prepPIC
	scsi            prepSCSI
	dma             [2]prepDMA
	systemControl   byte
	diskLight       bool
	serial          uart16550.UART
	index           byte
	cmos            [128]byte
	epoch, held     int64
	data            []byte
	address         uint16
}

func (n *prepBoard) clone() *prepBoard {
	if n == nil {
		return nil
	}
	copy := *n
	copy.scsi.msg = append([]byte(nil), n.scsi.msg...)
	copy.scsi.cdb = append([]byte(nil), n.scsi.cdb...)
	copy.scsi.data = append([]byte(nil), n.scsi.data...)
	if n.scsi.disk != nil {
		disk := *n.scsi.disk
		copy.scsi.disk = &disk
	}
	if n.scsi.cd != nil {
		cd := *n.scsi.cd
		copy.scsi.cd = &cd
	}
	copy.serial.TX = append([]byte(nil), n.serial.TX...)
	copy.data = append([]byte(nil), n.data...)
	return &copy
}

func prepTime(ticks uint64) time.Time {
	return time.Unix(int64(ticks/512000000), int64(ticks%512000000)*1000000000/512000000).UTC()
}

func (n *prepBoard) access(m *Machine, address uint64, write bool, value uint64, size int) (uint64, bool) {
	ticks := m.TB()
	// PReP type-0 configuration cycles select one slot with IDSEL.
	// Unpopulated slots and functions return all ones on reads.
	slot := (address &^ 0x7ff) ^ 0x80800000
	if slot >= 1<<11 && slot <= 1<<22 && slot&(slot-1) == 0 && size <= 4 && (address&255)+uint64(size) <= 256 {
		if address&0x700 != 0 {
			return uint64(1)<<(8*size) - 1, true
		}
		switch slot {
		case 1 << 11:
			return n.pciISA.access(int(address&255), size, write, value), true
		case 1 << 12:
			return n.pciSCSI.access(int(address&255), size, write, value), true
		case 1 << prepNetSlot:
			if n.net != nil {
				return n.net.configAccess(int(address&255), size, write, value), true
			}
			return uint64(1)<<(8*size) - 1, true
		default:
			return uint64(1)<<(8*size) - 1, true
		}
	}
	for i, base := range [2]uint64{0x80000000, 0xc0000000} {
		bar := uint64(binary.LittleEndian.Uint32(n.pciSCSI.config[16+4*i:]) &^ 255)
		offset := address - (base + bar)
		if n.pciSCSI.config[4]&(1<<i) != 0 && offset < 256 && uint64(size) <= 128-(offset&127) {
			return n.scsi.access(m, int(offset&127), size, write, value), true
		}
	}
	if n.net != nil && address >= 0x80000000 && address < 0x80800000 {
		if v, ok := n.net.io(address, size, write, value); ok {
			n.updateIRQ(m)
			return v, true
		}
	}
	if address == 0xbffffff0 && !write {
		return uint64(n.iack(m)), true
	}
	if size != 1 {
		return 0, false
	}
	if address >= 0x80000000 && address < 0x80000010 {
		return uint64(n.dma[0].access(byte(address), write, byte(value))), true
	}
	if address >= 0x800000c0 && address <= 0x800000de && address&1 == 0 {
		return uint64(n.dma[1].access(byte(address-0x800000c0)/2, write, byte(value))), true
	}
	if address >= 0x800003f8 && address <= 0x800003ff {
		defer n.updateIRQ(m)
		reg := int(address - 0x800003f8)
		now := prepTime(ticks)
		if write {
			if err := n.serial.Write(reg, byte(value), now, nil); err != nil {
				return 0, false
			}
			return value, true
		}
		b, err := n.serial.Read(reg, now)
		return uint64(b), err == nil
	}
	switch address {
	case 0x80000020, 0x80000021, 0x800000a0, 0x800000a1:
		i := (address >> 7) & 1
		b := n.pic[i].access(address&1 != 0, write, byte(value))
		n.updateIRQ(m)
		return uint64(b), true
	case 0x800004d0, 0x800004d1:
		i := address & 1
		if write {
			allowed := [2]byte{0xf8, 0xde}
			n.pic[i].levelMask = byte(value) & allowed[i]
			n.updateIRQ(m)
		}
		return uint64(n.pic[i].levelMask), true
	case 0x80000808: // hardfile activity light, write only
		if write {
			n.diskLight = value&1 != 0
		}
		return 0xff, true
	case 0x80000061: // AT system control port B, parity/channel check enables
		if write {
			n.systemControl = byte(value) & 15
		}
		return uint64(n.systemControl) | ((ticks/7680)&1)<<4, true
	case 0x80000070, 0x80000071:
		return uint64(n.cmosAccess(address, write, byte(value), ticks)), true
	case 0x80000074:
		if write {
			n.address = n.address&0xff00 | uint16(value)
		}
		return uint64(byte(n.address)), true
	case 0x80000075:
		if write {
			n.address = n.address&0xff | uint16(value)<<8
		}
		return uint64(n.address >> 8), true
	case 0x80000077:
		index := int(n.address) & (len(n.data) - 1)
		if write {
			n.data[index] = byte(value)
		}
		return uint64(n.data[index]), true
	}
	return 0, false
}

// cmosAccess selects a CMOS register or transfers one byte. Date/time
// registers use the machine's emulated clock, including while checkpointed.
func (n *prepBoard) cmosAccess(port uint64, write bool, value byte, ticks uint64) byte {
	if port == 0x80000070 {
		if write {
			n.index = value & 0x7f
		}
		return n.index
	}
	sec := int64(ticks / 512000000)
	when := time.Unix(n.epoch+sec, 0).UTC()
	reg := n.index
	if write {
		switch reg {
		case 0x0c, 0x0d:
			return 0
		case 0x0b:
			if value&0x80 != 0 && n.cmos[reg]&0x80 == 0 {
				n.held = when.Unix()
			}
			if value&0x80 == 0 && n.cmos[reg]&0x80 != 0 {
				n.epoch = n.held - sec
			}
		}
		n.cmos[reg] = value
		return value
	}
	if n.cmos[0xb]&0x80 != 0 {
		when = time.Unix(n.held, 0).UTC()
	}
	number := 0
	switch reg {
	case 0:
		number = when.Second()
	case 2:
		number = when.Minute()
	case 4:
		number = when.Hour()
	case 6:
		number = int(when.Weekday()) + 1
	case 7:
		number = when.Day()
	case 8:
		number = int(when.Month())
	case 9:
		number = when.Year() % 100
	case 0xa:
		const frequency = 512000000
		if n.cmos[0xb]&0x80 == 0 && n.cmos[0xa]&0x70 == 0x20 && ticks%frequency >= frequency-frequency/4096 {
			return n.cmos[reg]&0x7f | 0x80
		}
		return n.cmos[reg] & 0x7f
	case 0xd:
		return 0x80
	default:
		return n.cmos[reg]
	}
	pm := byte(0)
	if reg == 4 && n.cmos[0xb]&2 == 0 {
		if number >= 12 {
			pm = 0x80
		}
		number = (number+11)%12 + 1
	}
	if n.cmos[0xb]&4 == 0 {
		number = (number/10)<<4 | number%10
	}
	return byte(number) | pm
}
