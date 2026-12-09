package ata

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
)

const (
	diskSector = 512
	diskIdle   = statusReady | 0x10
)

// TaskFile is the byte-order boundary shared by disk and packet devices.
type TaskFile interface {
	Access(register int, data []byte, write bool) error
	Interrupt() bool
}

// Disk is a single ATA device with 28-bit addressing and sector PIO. Copying
// it preserves partial PIO state with the same block backing.
type Disk struct {
	media                      block.Device
	sectors                    int64
	cylinders, heads, track    int64
	task                       [8]byte
	control, feature, multiple byte
	buffer                     [diskSector]byte
	position, remaining        int
	lba                        int64
	pending, writing           bool
	identify, sleeping         bool
}

func NewDisk(media block.Device) (Disk, error) {
	if media == nil {
		return Disk{}, fmt.Errorf("ata: missing disk")
	}
	g := media.Geometry()
	if g.LogicalBlockSize != diskSector || g.Size <= 0 || g.Size%diskSector != 0 || g.Size/diskSector > 1<<28 {
		return Disk{}, fmt.Errorf("ata: disk requires 1 to 2^28 complete 512-byte sectors")
	}
	d := Disk{media: media, sectors: g.Size / diskSector}
	d.reset()
	return d, nil
}

func (d *Disk) reset() {
	d.track = min(63, d.sectors)
	d.heads = min(16, d.sectors/d.track)
	d.cylinders = min(16383, d.sectors/(d.heads*d.track))
	d.task = [8]byte{0, 1, 1, 1, 0, 0, 0xa0, diskIdle}
	d.feature, d.multiple = 0, 0
	d.position, d.remaining = 0, 0
	d.pending, d.writing, d.identify, d.sleeping = false, false, false, false
}

func (d *Disk) Interrupt() bool {
	return d.pending && d.control&2 == 0
}

// AcceptsCommandWrite reports whether this drive is selected and able to
// receive a command-register write. An accepted write acknowledges INTRQ.
func (d *Disk) AcceptsCommandWrite() bool {
	return d.task[6]&0x10 == 0 && d.control&4 == 0 && !d.sleeping
}

func (d *Disk) Access(register int, data []byte, write bool) error {
	if register == 0 {
		if len(data) != 2 && len(data) != 4 {
			return fmt.Errorf("ata: disk data port requires 16 or 32 bits")
		}
		d.accessData(data, write)
		return nil
	}
	if register < 1 || register > 8 || len(data) != 1 {
		return fmt.Errorf("ata: invalid disk register %d or transfer width %d", register, len(data))
	}
	if register == 8 && write {
		old := d.control
		d.control = data[0]
		if d.control&4 != 0 {
			d.task[7], d.pending = statusBusy, false
		} else if old&4 != 0 {
			d.reset()
		}
		return nil
	}
	if register == 6 && write {
		d.task[6] = data[0]
		return nil
	}
	if d.task[6]&0x10 != 0 {
		if !write {
			data[0] = 0
		}
		return nil
	}
	if write {
		if !d.AcceptsCommandWrite() {
			return nil
		}
		switch register {
		case 1:
			d.feature = data[0]
		case 7:
			d.command(data[0])
		default:
			d.task[register] = data[0]
		}
		return nil
	}
	data[0] = d.task[min(register, 7)]
	if register == 7 {
		d.pending = false
	}
	return nil
}

func (d *Disk) address() (int64, bool) {
	head := int64(d.task[6] & 15)
	if d.task[6]&0x40 != 0 {
		return head<<24 | int64(d.task[5])<<16 | int64(d.task[4])<<8 | int64(d.task[3]), true
	}
	cylinder := int64(d.task[5])<<8 | int64(d.task[4])
	sector := int64(d.task[3])
	if cylinder >= d.cylinders || head >= d.heads || sector < 1 || sector > d.track {
		return 0, false
	}
	return (cylinder*d.heads+head)*d.track + sector - 1, true
}

func (d *Disk) advance() {
	d.lba++
	d.remaining--
	d.task[2] = byte(d.remaining)
	if d.task[6]&0x40 != 0 {
		d.task[3], d.task[4], d.task[5] = byte(d.lba), byte(d.lba>>8), byte(d.lba>>16)
		d.task[6] = d.task[6]&0xf0 | byte(d.lba>>24)&15
		return
	}
	cylinder := d.lba / (d.track * d.heads)
	d.task[3] = byte(d.lba%d.track + 1)
	d.task[4], d.task[5] = byte(cylinder), byte(cylinder>>8)
	d.task[6] = d.task[6]&0xf0 | byte(d.lba/d.track%d.heads)
}

func (d *Disk) complete(code byte) {
	d.remaining = 0
	d.task[1], d.task[7], d.pending = code, diskIdle, true
	if code != 0 {
		d.task[7] |= statusError
	}
}

func (d *Disk) command(command byte) {
	d.pending, d.identify, d.writing = false, false, false
	d.task[1], d.position, d.remaining = 0, 0, 0
	switch command {
	case 0xec: // IDENTIFY DEVICE.
		d.identity()
		d.identify, d.pending = true, true
		d.task[7] = diskIdle | statusDRQ
		return
	case 0x20, 0x21, 0x30, 0x31, 0x40, 0x41, 0xc4, 0xc5:
		d.startPIO(command)
		return
	case 0x90: // EXECUTE DEVICE DIAGNOSTIC.
		d.task[1], d.task[7], d.pending = 1, diskIdle, true
		return
	case 0x91: // INITIALIZE DEVICE PARAMETERS.
		heads, sectors := int64(d.task[6]&15)+1, int64(d.task[2])
		if sectors == 0 || sectors > 63 || heads*sectors > d.sectors {
			d.complete(4)
			return
		}
		d.heads, d.track = heads, sectors
		d.cylinders = min(16383, d.sectors/(heads*sectors))
	case 0xc6: // SET MULTIPLE MODE.
		if d.task[2] > 1 {
			d.complete(4)
			return
		}
		d.multiple = d.task[2]
	case 0xe0, 0xe1, 0xe2, 0xe3: // STANDBY and IDLE.
	case 0xe5: // CHECK POWER MODE.
		d.task[2] = 0xff
	case 0xe6: // SLEEP.
		d.sleeping = true
	case 0xe7: // FLUSH CACHE.
		if d.media.Capabilities().Flush {
			if flusher, ok := d.media.(block.Flusher); !ok || flusher.Flush() != nil {
				d.complete(4)
				return
			}
		}
	case 0xef: // SET FEATURES.
		if d.feature != 3 || d.task[2] > 0x0c {
			d.complete(4)
			return
		}
	default:
		d.complete(4)
		return
	}
	d.complete(0)
}

func (d *Disk) startPIO(command byte) {
	if (command == 0xc4 || command == 0xc5) && d.multiple == 0 {
		d.complete(4)
		return
	}
	lba, ok := d.address()
	count := int(d.task[2])
	if count == 0 {
		count = 256
	}
	if !ok || int64(count) > d.sectors-lba {
		d.complete(0x10)
		return
	}
	d.lba, d.remaining = lba, count
	switch command {
	case 0x40, 0x41: // READ VERIFY.
		d.complete(0)
	case 0x30, 0x31, 0xc5:
		if _, ok := d.media.(block.Writer); !ok || !d.media.Capabilities().Writable {
			d.complete(4)
			return
		}
		d.task[7], d.writing = diskIdle|statusDRQ, true
	default:
		d.readSector()
	}
}

func (d *Disk) readSector() {
	if n, err := d.media.ReadAt(d.buffer[:], d.lba*diskSector); n != diskSector || err != nil {
		d.complete(0x40)
		return
	}
	d.task[7], d.pending = diskIdle|statusDRQ, true
}

func (d *Disk) accessData(data []byte, write bool) {
	if d.task[6]&0x10 != 0 || d.task[7]&statusDRQ == 0 || write != d.writing {
		if !write {
			for i := range data {
				data[i] = 0xff
			}
		}
		return
	}
	count := min(len(data), diskSector-d.position)
	window := d.buffer[d.position : d.position+count]
	if write {
		copy(window, data)
	} else {
		clear(data)
		copy(data, window)
	}
	d.position += count
	if d.position != diskSector {
		return
	}
	d.position = 0
	if d.identify {
		d.identify = false
		d.task[7] = diskIdle
		return
	}
	if write {
		if n, err := d.media.(block.Writer).WriteAt(d.buffer[:], d.lba*diskSector); n != diskSector || err != nil {
			d.complete(0x40)
			return
		}
	}
	d.advance()
	if d.remaining == 0 {
		if write {
			d.complete(0)
		} else {
			d.task[7] = diskIdle
		}
	} else if write {
		d.pending = true
	} else {
		d.readSector()
	}
}

func (d *Disk) identity() {
	clear(d.buffer[:])
	word := func(index int, value uint16) { binary.LittleEndian.PutUint16(d.buffer[index*2:], value) }
	word(0, 0x40)
	word(1, uint16(d.cylinders))
	word(3, uint16(d.heads))
	word(6, uint16(d.track))
	identifyString(d.buffer[20:40], "TREXATA0001")
	identifyString(d.buffer[46:54], "0001")
	identifyString(d.buffer[54:94], "TinyRangeX ATA disk")
	word(47, 0x8001)
	word(49, 0x200) // LBA with programmed I/O.
	word(53, 1)
	word(54, uint16(d.cylinders))
	word(55, uint16(d.heads))
	word(56, uint16(d.track))
	chs := uint32(d.cylinders * d.heads * d.track)
	word(57, uint16(chs))
	word(58, uint16(chs>>16))
	word(59, 0x100|uint16(d.multiple))
	word(60, uint16(d.sectors))
	word(61, uint16(d.sectors>>16))
}

func identifyString(data []byte, value string) {
	for i := range data {
		data[i] = ' '
	}
	for i := 0; i < min(len(value), len(data)); i++ {
		data[i^1] = value[i]
	}
}
