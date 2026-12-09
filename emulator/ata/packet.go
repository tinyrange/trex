// Package ata implements portable ATA task-file devices.
package ata

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
	"github.com/tinyrange/trex/storage"
)

const (
	statusBusy  = 0x80
	statusReady = 0x40
	statusDRQ   = 8
	statusError = 1
)

// Packet is an ATAPI optical drive attached as device zero. A copied drive
// shares its immutable disc and result bytes, and keeps independent registers
// and transfer positions.
type Packet struct {
	optical            scsi.Optical
	task               [8]byte
	control            byte
	feature            byte
	pending            bool
	command            [12]byte
	commandPosition    int
	limit              int
	result             []byte
	stream             storage.Reader
	streamOffset       int64
	position, phaseEnd int
	isIdentify         bool
}

func NewPacket(media block.Device) (Packet, error) {
	device, err := scsi.NewCDROM(media)
	if err != nil {
		return Packet{}, err
	}
	d := Packet{optical: device}
	d.reset()
	return d, nil
}

func (d *Packet) reset() {
	d.task = [8]byte{0, 1, 1, 1, 0x14, 0xeb, 0xa0, statusReady}
	d.feature = 0
	d.result = nil
	d.stream, d.streamOffset = nil, 0
	d.position, d.phaseEnd, d.commandPosition = 0, 0, -1
	d.pending = false
}

func (d *Packet) Interrupt() bool { return d.pending && d.control&2 == 0 }

// Access transfers a register or the little-endian data port in device byte
// order. Register 8 is alternate status/device control.
func (d *Packet) Access(register int, data []byte, write bool) error {
	if register == 0 {
		if len(data) != 2 && len(data) != 4 {
			return fmt.Errorf("ATAPI data port requires 16 or 32 bits")
		}
		return d.accessData(data, write)
	}
	if register < 1 || register > 8 || len(data) != 1 {
		return fmt.Errorf("invalid ATAPI register %d or transfer width %d", register, len(data))
	}
	if write && register == 8 {
		old := d.control
		d.control = data[0]
		if d.control&4 != 0 {
			d.task[7] = statusBusy
			d.pending = false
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
		if register == 7 {
			d.start(data[0])
		} else if d.control&4 == 0 {
			if register == 1 {
				d.feature = data[0]
			} else {
				d.task[register] = data[0]
			}
		}
		return nil
	}
	if register >= 7 {
		data[0] = d.task[7]
		if register == 7 {
			d.pending = false
		}
	} else {
		data[0] = d.task[register]
	}
	return nil
}

func (d *Packet) start(command byte) {
	if d.control&4 != 0 {
		return
	}
	feature := d.feature
	d.commandPosition = -1
	d.position, d.phaseEnd = 0, 0
	d.result, d.pending = nil, false
	d.stream, d.streamOffset = nil, 0
	d.isIdentify = false
	d.task[1] = 0
	switch command {
	case 8: // DEVICE RESET.
		d.reset()
	case 0xa0: // PACKET.
		if feature&1 != 0 {
			d.finish(4) // Only programmed I/O is advertised.
			return
		}
		d.limit = int(d.task[4]) | int(d.task[5])<<8
		if d.limit == 0 {
			d.limit = 65536
		}
		d.limit &^= 1
		if d.limit == 0 {
			d.finish(4)
			return
		}
		d.commandPosition = 0
		d.task[2], d.task[7] = 1, statusReady|statusDRQ // Command out.
	case 0xa1: // IDENTIFY PACKET DEVICE.
		d.result, d.limit, d.isIdentify = packetIdentity(), 512, true
		d.nextPhase()
	case 0xef: // SET FEATURES.
		if feature == 3 && d.task[2] <= 0x0c {
			d.finish(0) // PIO mode selection.
		} else {
			d.finish(4)
		}
	case 0xec: // IDENTIFY DEVICE is only accepted by ordinary ATA disks.
		d.task[4], d.task[5] = 0x14, 0xeb
		d.finish(4)
	default:
		d.finish(4)
	}
}

func (d *Packet) accessData(data []byte, write bool) error {
	if d.task[6]&0x10 != 0 || d.task[7]&statusDRQ == 0 {
		if !write {
			for i := range data {
				data[i] = 0xff
			}
		}
		return nil
	}
	if d.commandPosition >= 0 {
		if !write || len(data) > len(d.command)-d.commandPosition {
			d.finish(4)
			return nil
		}
		d.commandPosition += copy(d.command[d.commandPosition:], data)
		if d.commandPosition == len(d.command) {
			d.commandPosition = -1
			result, stream, err := d.optical.ExecutePhased(d.command[:])
			if err != nil {
				return err
			}
			if d.finishError(result) {
				return nil
			}
			d.result, d.stream = result.Data, stream
			d.nextPhase()
		}
		return nil
	}
	if write {
		d.finish(4)
		return nil
	}
	clear(data)
	d.position += copy(data, d.result[d.position:d.phaseEnd])
	if d.position == d.phaseEnd {
		if d.isIdentify {
			d.result = nil
			d.task[7], d.pending = statusReady, false
		} else {
			d.nextPhase()
		}
	}
	return nil
}

func (d *Packet) nextPhase() {
	if d.stream != nil {
		remaining := d.stream.Size() - d.streamOffset
		count := int(min(int64(d.limit), remaining))
		if count == 0 {
			d.finish(0)
			return
		}
		phase := make([]byte, count)
		if d.finishError(d.optical.ReadPhase(d.stream, phase, d.streamOffset)) {
			return
		}
		d.result, d.position = phase, 0
		d.streamOffset += int64(count)
	}
	count := min(d.limit, len(d.result)-d.position)
	if count == 0 {
		d.finish(0)
		return
	}
	d.phaseEnd = d.position + count
	if !d.isIdentify {
		d.task[2], d.task[4], d.task[5] = 2, byte(count), byte(count>>8) // Data in.
	}
	d.task[7], d.pending = statusReady|statusDRQ, true
}

func (d *Packet) finishError(result scsi.Result) bool {
	if result.Status == 0 {
		return false
	}
	code := byte(4)
	if len(result.Sense) > 2 {
		code |= (result.Sense[2] & 15) << 4
	}
	d.finish(code)
	return true
}

func (d *Packet) finish(code byte) {
	d.task[1], d.task[2], d.task[7] = code, 3, statusReady // Status in.
	if code != 0 {
		d.task[7] |= statusError
	}
	d.pending, d.commandPosition, d.result = true, -1, nil
	d.stream = nil
}

func packetIdentity() []byte {
	data := make([]byte, 512)
	binary.LittleEndian.PutUint16(data, 0x8580) // ATAPI CD-ROM, removable, 12-byte packets.
	identifyString(data[54:94], "TinyRangeX ATAPI CD-ROM")
	return data
}
