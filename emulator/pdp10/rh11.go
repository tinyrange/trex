package pdp10

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	rhBase     = 0o1776700
	ubaMap     = 0o1763000
	ubaStatus  = 0o1763100
	uba3Map    = 0o3763000
	uba3Status = 0o3763100
	rpCS1      = 0o00
	rpWC       = 0o02
	rpBA       = 0o04
	rpDA       = 0o06
	rpCS2      = 0o10
	rpDS       = 0o12
	rpAS       = 0o16
	rpDT       = 0o26
	rpSN       = 0o30
	rpDC       = 0o34
	rpCC       = 0o36
	rpReady    = 0o200
	rpPresent  = 0o4000
)

type rpUnit struct {
	pack                   storage.Reader
	writer                 io.WriterAt
	registers              [0o50]uint64
	volumeValid, attention bool
}

type unibusFault struct {
	address uint64
}

func (f unibusFault) Error() string {
	return fmt.Sprintf("no Unibus register at %08o", f.address)
}

type rh11 struct {
	units                   [8]rpUnit
	registers               [0o50]uint64
	pageMap, pageMap3       [64]uint64
	ubaControl, ubaControl3 uint64
	interruptPending        bool
}

func (r *rh11) reset() {
	r.registers = [0o50]uint64{}
	r.registers[rpCS1] = rpReady | rpPresent
	r.registers[rpCS2] = 0o300
	r.interruptPending = false
	for i := range r.units {
		r.units[i].registers = [0o50]uint64{}
		r.units[i].attention = false
	}
}

func (r *rh11) unit() *rpUnit {
	return &r.units[r.registers[rpCS2]&7]
}

func (r *rh11) read(address uint64) (uint64, error) {
	switch {
	case address >= ubaMap && address < ubaMap+64:
		entry := r.pageMap[address-ubaMap]
		return (entry&0o740000)<<13 | (entry&0o3777)<<9, nil
	case address >= uba3Map && address < uba3Map+64:
		entry := r.pageMap3[address-uba3Map]
		return (entry&0o740000)<<13 | (entry&0o3777)<<9, nil
	case address == uba3Status:
		return r.ubaControl3, nil
	case address == ubaStatus:
		status := r.ubaControl
		if r.interruptPending {
			status |= 0o4000
		}
		return status, nil
	case address == ubaStatus+1: // Maintenance register.
		return 0, nil
	case address >= rhBase && address < rhBase+uint64(len(r.registers)) && address&1 == 0:
		register := address - rhBase
		unit := r.unit()
		switch register {
		case rpCS1:
			status := r.registers[register]
			for _, drive := range r.units {
				if drive.attention {
					status |= 0o100000
					break
				}
			}
			return status, nil
		case rpWC, rpBA, rpCS2:
			return r.registers[register], nil
		case rpDS:
			if unit.pack == nil {
				return 0o400, nil
			}
			status := uint64(0o10600)
			if unit.volumeValid {
				status |= 0o100
			}
			if unit.writer == nil {
				status |= 0o4000
			}
			if unit.attention {
				status |= 0o100000
			}
			return status, nil
		case rpAS:
			var attention uint64
			for index, drive := range r.units {
				if drive.attention {
					attention |= 1 << index
				}
			}
			return attention, nil
		case rpDT:
			return 0o20022, nil
		case rpSN:
			return (r.registers[rpCS2] & 7) + 1, nil
		default:
			return unit.registers[register], nil
		}
	default:
		return 0, unibusFault{address: address}
	}
}

func (r *rh11) write(address, word uint64, memory []uint64) error {
	switch {
	case address >= ubaMap && address < ubaMap+64:
		r.pageMap[address-ubaMap] = word & 0o743777
	case address >= uba3Map && address < uba3Map+64:
		r.pageMap3[address-uba3Map] = word & 0o743777
	case address == uba3Status:
		r.ubaControl3 = (r.ubaControl3&0o440000)&^word | word&0o277
	case address == ubaStatus:
		if word&0o100 != 0 {
			r.reset()
		}
		r.ubaControl = (r.ubaControl&0o440000)&^word | word&0o277
	case address == ubaStatus+1:
	case address >= rhBase && address < rhBase+uint64(len(r.registers)) && address&1 == 0:
		register := address - rhBase
		word &= 0xffff
		unit := r.unit()
		switch register {
		case rpCS2:
			if word&0o40 != 0 {
				r.reset()
			}
			r.registers[rpCS2] = 0o300 | word&0o17
		case rpWC, rpBA:
			r.registers[register] = word
		case rpCS1:
			r.registers[rpCS1] = rpReady | rpPresent | word&0o1576
			r.interruptPending = false
			if word&1 == 0 {
				return nil
			}
			switch word & 0o76 {
			case 0: // No operation.
			case 0o04: // Seek.
				unit.registers[rpCC] = unit.registers[rpDC]
				unit.attention = true
			case 0o10: // Drive clear.
				unit.attention = false
				unit.registers[0o14] = 0
			case 0o12: // Release.
			case 0o20: // Read-in preset.
				unit.volumeValid = true
				unit.registers[rpDA], unit.registers[rpDC] = 0, 0
			case 0o22:
				unit.volumeValid = true
			case 0o60, 0o70:
				if err := r.transfer(memory, word&0o76 == 0o60); err != nil {
					return err
				}
				r.interruptPending = word&0o100 != 0
			default:
				return fmt.Errorf("unsupported RH11 function %02o", word&0o76)
			}
		case rpAS:
			for index := range r.units {
				if word&(1<<index) != 0 {
					r.units[index].attention = false
				}
			}
		default:
			unit.registers[register] = word
		}
	default:
		return unibusFault{address: address}
	}
	return nil
}

func (r *rh11) transfer(memory []uint64, write bool) error {
	unit := r.unit()
	if unit.pack == nil {
		return fmt.Errorf("RP06 unit %d is unattached", r.registers[rpCS2]&7)
	}
	if write && unit.writer == nil {
		return fmt.Errorf("RP06 unit %d is write protected", r.registers[rpCS2]&7)
	}
	diskAddress := unit.registers[rpDC]<<24 | unit.registers[rpDA]
	sector, err := sectorNumber(diskAddress)
	if err != nil {
		return err
	}
	busAddress := r.registers[rpBA] | (r.registers[rpCS1]&0o1400)<<8
	count := -int16(r.registers[rpWC])
	if count&1 != 0 || busAddress&3 != 0 {
		return fmt.Errorf("RH11 unaligned 36-bit transfer at %06o count %d", busAddress, count)
	}
	words := int(uint16(count)) / 2
	if words == 0 {
		words = 1 << 15
	}
	data := make([]uint64, words)
	if !write {
		if err := readWords(unit.pack, sector, data); err != nil {
			return err
		}
	}
	for index, word := range data {
		page := r.pageMap[busAddress>>11&63]
		if page&0o640000 != 0o40000 {
			return fmt.Errorf("RH11 invalid Unibus map entry %06o for address %06o", page, busAddress)
		}
		physical := (page&0o3777)<<9 | (busAddress>>2)&511
		if physical >= uint64(len(memory)) {
			return fmt.Errorf("RH11 DMA beyond physical memory at %06o", physical)
		}
		if write {
			data[index] = memory[physical]
		} else {
			memory[physical] = word
		}
		if r.registers[rpCS2]&0o10 == 0 {
			busAddress = (busAddress + 4) & halfMask
		}
	}
	if write {
		buf := make([]byte, len(data)*8)
		for index, word := range data {
			binary.LittleEndian.PutUint64(buf[index*8:], word)
		}
		written, err := unit.writer.WriteAt(buf, sector*sectorBytes)
		if err != nil {
			return fmt.Errorf("RP06 sector %d: %w", sector, err)
		}
		if written != len(buf) {
			return fmt.Errorf("RP06 sector %d: %w", sector, io.ErrShortWrite)
		}
	}
	r.registers[rpWC] = 0
	r.registers[rpBA] = busAddress & 0xffff
	r.registers[rpCS1] = r.registers[rpCS1]&^0o1400 | (busAddress>>8)&0o1400
	next := uint64(sector) + (uint64(words)+wordsPerSector-1)/wordsPerSector
	unit.registers[rpDA] = (next/sectorsPerTrack)%tracksPerCylinder<<8 | next%sectorsPerTrack
	unit.registers[rpDC] = next / (sectorsPerTrack * tracksPerCylinder)
	unit.registers[rpCC] = unit.registers[rpDC]
	return nil
}

func (r *rh11) interruptLevel() uint64 {
	if r.interruptPending {
		return r.ubaControl >> 3 & 7
	}
	if r.registers[rpCS1]&0o100 != 0 {
		for _, unit := range r.units {
			if unit.attention {
				return r.ubaControl >> 3 & 7
			}
		}
	}
	return 0
}

func (r *rh11) missing(address uint64) {
	if address>>18 == 1 {
		r.ubaControl |= 0o440000
	}
	if address>>18 == 3 {
		r.ubaControl3 |= 0o440000
	}
}
