// Package wd33c93 implements the indirect-register SCSI controller shared by Sun and SGI workstations.
package wd33c93

import (
	"slices"

	"github.com/tinyrange/trex/scsi"
)

const (
	scsiDataOut = 0
	scsiStatus  = 3
	wdStatus    = 23
	wdCommand   = 24
	wdData      = 25
	wdAuxStatus = 27
)

// WD33C93A indirect registers. A read of SCSI status acknowledges the
// interrupt, while the directly addressed auxiliary status is non-destructive.
type Controller struct {
	ModelB      bool
	address     byte
	Registers   [27]byte
	initiatorID byte
	IRQ         bool
	data        []byte
	scsiStatus  byte
	nextStatus  byte
	phase       byte
	selected    bool
	pio         []byte
	pioCount    uint32
	writeCDB    []byte
	WriteData   []byte
	writeLen    uint32
	combined    bool
	dmaPending  bool
}

type Host interface {
	SCSITarget(target byte) *scsi.Disk
	SCSIDMAEnabled(toRAM bool) bool
	SCSITransfer(data []byte, toRAM bool) bool
}

func truth(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

func (s Controller) Clone() Controller {
	s.data = slices.Clone(s.data)
	s.pio = slices.Clone(s.pio)
	s.writeCDB = slices.Clone(s.writeCDB)
	s.WriteData = slices.Clone(s.WriteData)
	return s
}
func (s *Controller) Remaining() int { return len(s.data) }
func (s *Controller) Status() byte   { return s.scsiStatus }

func (s *Controller) Port(host Host, dataPort bool, value byte, write bool) uint32 {
	// BSY describes a transfer running in the controller, not a target
	// that remains selected while its phase interrupt is serviced.
	request := len(s.data) != 0 || s.pioCount != 0
	busy := s.selected || len(s.data) != 0
	if s.ModelB {
		busy = request && !s.IRQ
	}
	aux := truth(s.IRQ)<<7 | truth(busy)<<5 | truth(request)
	if !dataPort {
		if write {
			s.address = value & 31
		}
		return aux
	}
	address := s.address
	if address == wdAuxStatus || address == 31 {
		return aux
	}
	if address >= byte(len(s.Registers)) {
		return 0
	}
	if address != wdCommand && address != wdData {
		s.address++
	}
	if write {
		switch address {
		case wdStatus, 26:
			// Status and the WD33C93A queue-tag location are read-only.
		case wdCommand:
			s.command(host, value)
		case wdData:
			s.Registers[address] = value
			if s.pioCount != 0 {
				s.pio = append(s.pio, value)
				s.pioCount--
				s.setTransferCount(s.TransferCount() - 1)
				if s.pioCount == 0 {
					s.pioOut(host)
				}
			}
		default:
			s.Registers[address] = value
		}
	} else {
		switch address {
		case wdStatus:
			status := s.Registers[wdStatus]
			s.IRQ = false
			if s.nextStatus != 0 {
				s.signal(s.nextStatus)
				s.nextStatus = 0
			}
			return uint32(status)
		case wdData:
			if len(s.data) != 0 {
				s.Registers[wdData] = s.data[0]
				s.data = s.data[1:]
				s.setTransferCount(s.TransferCount() - 1)
				if len(s.data) == 0 {
					s.dmaPending = false
					if s.selected {
						s.finishPIOIn()
					} else {
						s.complete()
					}
				}
			}
		}
	}
	return uint32(s.Registers[address])
}

func (s *Controller) signal(status byte) {
	s.Registers[wdStatus], s.IRQ = status, true
}

func (s *Controller) reset() {
	ownID := s.Registers[0]
	// Reset latches the arbitration ID. Later writes to the shared
	// OWN ID/CDB SIZE register can describe a command length.
	*s = Controller{address: wdCommand, ModelB: s.ModelB, initiatorID: ownID & 7}
	s.Registers[0] = ownID
	s.signal(ownID >> 3 & 1)
}

func (s *Controller) TransferCount() uint32 {
	return uint32(s.Registers[18])<<16 | uint32(s.Registers[19])<<8 | uint32(s.Registers[20])
}

func (s *Controller) setTransferCount(n uint32) {
	s.Registers[18], s.Registers[19], s.Registers[20] = byte(n>>16), byte(n>>8), byte(n)
}

func (s *Controller) complete() {
	s.Registers[15], s.Registers[16] = s.scsiStatus, 0x60
	s.signal(0x16)
}

func (s *Controller) command(host Host, command byte) {
	s.Registers[wdCommand] = command
	switch command & 0x7f {
	case 0:
		s.reset()
	case 1:
		s.clearSelection()
		s.data = nil
		s.signal(0x22) // Selection or transfer aborted.
	case 2, 3:
		// Assert ATN and negate ACK do not finish a command.
	case 4:
		s.clearSelection()
		s.data = nil
	case 0x0f:
		s.Registers[1] |= 4 // Set intermediate disconnect interrupt enable.
	case 0x20:
		s.transferInfo(host, command&0x80 != 0)
	case 6, 7, 8, 9:
		target := s.Registers[21] & 7
		if host.SCSITarget(target) == nil || s.initiatorID == target {
			s.signal(0x42)
			return
		}
		if command&0x7f < 8 {
			phase := byte(2) // Command.
			if command&0x7f == 6 {
				phase = 6 // Message out after SELECT WITH ATN.
			}
			s.phase, s.selected = phase, true
			s.nextStatus = 0x88 | phase
			s.signal(0x11)
			return
		}
		if s.combined && len(s.writeCDB) != 0 {
			s.writeBurst(host, s.TransferCount(), false)
			return
		}
		s.clearSelection()
		s.selectAndTransfer(host, host.SCSITarget(target))
	default:
		s.signal(0x40)
	}
}

func (s *Controller) clearSelection() {
	s.selected, s.phase, s.nextStatus = false, 0, 0
	s.pio, s.pioCount, s.writeCDB, s.WriteData = nil, 0, nil, nil
	s.writeLen, s.combined, s.dmaPending = 0, false, false
}

func (s *Controller) transferInfo(host Host, single bool) {
	if !s.selected {
		s.signal(0x40)
		return
	}
	count := s.TransferCount()
	if single || count == 0 {
		count = 1
	}
	s.setTransferCount(count)
	switch s.phase {
	case 6, 2:
		// MESSAGE OUT and COMMAND are short initiator messages.
		if count > 260 {
			s.signal(0x48 | s.phase)
			return
		}
		s.pio, s.pioCount = make([]byte, 0, count), count
	case scsiDataOut:
		s.writeBurst(host, count, true)
	case 1:
		s.data = s.data[:min(uint32(len(s.data)), count)]
		s.DMA(host)
	case 3:
		s.data = []byte{s.scsiStatus}
	case 7:
		s.data = []byte{0} // COMMAND COMPLETE.
	default:
		s.signal(0x48 | s.phase)
	}
}

func (s *Controller) pioOut(host Host) {
	if s.phase == 6 {
		s.phase = 2
		s.signal(0x18 | s.phase)
		return
	}
	target := host.SCSITarget(s.Registers[21] & 7)
	if target == nil {
		s.clearSelection()
		s.signal(0x42)
		return
	}
	if s.phase == scsiDataOut {
		s.appendWrite(target, s.pio)
		return
	}
	cdb := s.pio
	length, err := target.DataOutSize(cdb)
	if err != nil {
		s.clearSelection()
		s.signal(0x40)
		return
	}
	if length != 0 {
		s.beginWrite(cdb, length, false)
		s.signal(0x18)
		return
	}
	r, err := target.Execute(cdb, nil)
	if err != nil {
		s.clearSelection()
		s.signal(0x40)
		return
	}
	s.scsiStatus, s.data, s.phase = r.Status, r.Data, 3
	if len(s.data) != 0 {
		s.phase = 1
	}
	s.signal(0x18 | s.phase)
}

func (s *Controller) beginWrite(cdb []byte, length uint32, combined bool) {
	s.writeCDB = append([]byte(nil), cdb...)
	s.WriteData = make([]byte, 0, length)
	s.writeLen, s.combined = length, combined
	s.phase, s.selected = scsiDataOut, true
}

func (s *Controller) writeBurst(host Host, count uint32, allowPIO bool) {
	target := host.SCSITarget(s.Registers[21] & 7)
	if len(s.writeCDB) == 0 || target == nil {
		s.signal(0x40)
		return
	}
	n := min(count, s.writeLen-uint32(len(s.WriteData)))
	if n == 0 {
		s.appendWrite(target, nil)
		return
	}
	if host.SCSIDMAEnabled(false) {
		window := dmaWindow(host, n)
		data := make([]byte, window)
		if !host.SCSITransfer(data, false) {
			s.signal(0x48)
			return
		}
		s.setTransferCount(count - window)
		if window < n {
			s.WriteData = append(s.WriteData, data...)
			s.dmaPending = true
			return
		}
		s.dmaPending = false
		s.appendWrite(target, data)
	} else if allowPIO {
		s.pio = make([]byte, 0, n)
		s.pioCount = n
	} else {
		s.appendWrite(target, nil)
	}
}

func (s *Controller) appendWrite(target *scsi.Disk, data []byte) {
	s.WriteData = append(s.WriteData, data...)
	if uint32(len(s.WriteData)) < s.writeLen {
		if s.combined {
			s.Registers[16] = 0x46 // Select-and-transfer paused at the transfer count.
			s.signal(0x48 | scsiDataOut)
		} else {
			s.signal(0x18 | scsiDataOut)
		}
		return
	}
	result, err := target.Execute(s.writeCDB, s.WriteData)
	if err != nil {
		s.clearSelection()
		s.signal(0x40)
		return
	}
	s.scsiStatus = result.Status
	if s.combined {
		s.clearSelection()
		s.complete()
	} else {
		s.writeCDB, s.WriteData, s.pio, s.writeLen = nil, nil, nil, 0
		s.phase = scsiStatus
		s.signal(0x18 | scsiStatus)
	}
}

func (s *Controller) finishPIOIn() {
	switch s.phase {
	case 1:
		s.phase = 3
	case 3:
		s.phase = 7
	case 7:
		s.clearSelection()
		s.signal(0x41)
		return
	}
	s.signal(0x18 | s.phase)
}

func (s *Controller) selectAndTransfer(host Host, target *scsi.Disk) {
	s.scsiStatus, s.data, s.IRQ = 0, nil, false
	cdb := s.Registers[3:15]
	count := s.TransferCount()
	length, err := target.DataOutSize(cdb)
	if err != nil {
		s.signal(0x40)
		return
	}
	if length != 0 {
		s.beginWrite(cdb, length, true)
		s.writeBurst(host, count, false)
		return
	}
	result, err := target.Execute(cdb, nil)
	if err != nil {
		s.signal(0x40)
		return
	}
	s.scsiStatus = result.Status
	s.data = result.Data[:min(uint32(len(result.Data)), count)]
	if len(s.data) == 0 {
		s.complete()
		return
	}
	s.DMA(host)
}

func dmaWindow(host Host, n uint32) uint32 {
	if h, ok := host.(interface{ SCSIDMAWindow() uint32 }); ok {
		return min(n, h.SCSIDMAWindow())
	}
	return n
}

// DMAPending indicates a transfer paused at a board DMA window boundary.
func (s *Controller) DMAPending() bool { return s.dmaPending }

func (s *Controller) DMA(host Host) {
	if s.dmaPending && len(s.writeCDB) != 0 {
		if host.SCSIDMAEnabled(false) {
			s.writeBurst(host, s.TransferCount(), false)
		}
		return
	}
	if len(s.data) == 0 {
		return
	}
	if !host.SCSIDMAEnabled(true) {
		s.dmaPending = s.Registers[1]&0xe0 != 0
		return
	}
	n := dmaWindow(host, uint32(len(s.data)))
	if !host.SCSITransfer(s.data[:n], true) {
		s.data = nil
		s.dmaPending = false
		s.signal(0x49)
		return
	}
	s.setTransferCount(s.TransferCount() - n)
	s.data = s.data[n:]
	s.dmaPending = len(s.data) != 0
	if s.dmaPending {
		return
	}
	if s.selected {
		s.finishPIOIn()
	} else {
		s.complete()
	}
}
