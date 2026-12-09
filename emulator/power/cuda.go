package power

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/emulator/via6522"
)

const (
	cudaRequest     = 1 << 3
	cudaAcknowledge = 1 << 4
	cudaTransfer    = 1 << 5
	cudaHandshake   = cudaAcknowledge | cudaTransfer
	cudaROMBase     = 0x0b00
	cudaAddressMask = 0x1fff
	cudaROMSize     = cudaAddressMask + 1 - cudaROMBase
	cudaMaxCommand  = 3 + 256 // Packet type, command, address and I²C data.
	cudaRAMBase     = 0x80
	cudaPowerFlags  = 0x89
	cudaServerFlags = 0xa3
	cudaPollPeriod  = 0xa4
	cudaTickleCount = 0xa6
	cudaRTIPeriod   = 62500 // 131072 cycles at the Cuda's 2.097152 MHz bus clock, in microseconds.
)

type cuda struct {
	via                     via6522.VIA
	host                    byte
	request                 bool
	autoPoll                bool
	adbMask                 uint16
	powerMessages           bool
	secondMode              byte
	lastSecond              uint64
	lastRTI                 uint64
	fullSecond              bool
	shiftAt                 uint64
	announceResponse        bool
	ticks                   uint64
	shiftByte               byte
	command                 [cudaMaxCommand]byte
	response                [32]byte
	commandLen, responseLen int
	responseIndex           int
	epoch                   uint32
	workRAM                 [0x100 - cudaRAMBase]byte
	pram                    [256]byte
	firmware                []byte
	memoryAddress           uint16
	memoryRead              bool
	spd                     [2][256]byte
	spdSlot                 byte
	spdIndex                [2]byte
}

func newCUDA() cuda {
	d := cuda{host: cudaHandshake, epoch: 2997993600} // 1999-01-01, Macintosh epoch.
	d.writeMemory(cudaPollPeriod, 11)
	return d
}

func (d *cuda) advance(now uint64) {
	timer := now/100000*78336 + now%100000*78336/100000
	for d.ticks < timer {
		d.via.Tick()
		d.ticks++
	}
	if d.shiftAt != 0 && now >= d.shiftAt {
		if d.announceResponse {
			d.request = d.hasResponse()
			d.announceResponse = false
		}
		d.via.CompleteShift(d.shiftByte)
		d.shiftAt = 0
	}
	if rti := now / cudaRTIPeriod; rti > d.lastRTI {
		count := &d.workRAM[cudaTickleCount-cudaRAMBase]
		if *count != 0 {
			*count -= byte(min(uint64(*count), rti-d.lastRTI))
			if *count == 0 {
				d.workRAM[cudaPowerFlags-cudaRAMBase] &^= 1
			}
		}
		d.lastRTI = rti
	}
	d.advanceClock(now / 1000000)
}

func (d *cuda) advanceClock(second uint64) {
	if d.secondMode == 0 || second <= d.lastSecond {
		return
	}
	d.fullSecond = d.fullSecond || second-d.lastSecond > 1
	d.lastSecond = second
	if d.host&cudaTransfer == 0 || d.shiftAt != 0 || d.request || d.hasResponse() {
		d.fullSecond = true
		return
	}
	clock := d.epoch + uint32(second)
	d.responseIndex = 0
	switch {
	case d.fullSecond || d.secondMode == 1 || clock&3 == 0:
		d.response[0], d.response[1], d.response[2] = 1, 0, 3
		binary.BigEndian.PutUint32(d.response[3:], clock)
		d.responseLen = 7
	case d.secondMode == 2:
		d.response[0], d.response[1], d.response[2] = 1, 0, 3
		d.responseLen = 3
	default:
		d.response[0], d.responseLen = 3, 1
	}
	d.fullSecond = false
	d.request = true
	d.via.Signal(via6522.Shift)
}

func (d *cuda) access(now uint64, register byte, write bool, data byte) (byte, error) {
	d.advance(now)
	if !write {
		pins := byte(0xff)
		if d.request {
			pins &^= cudaRequest
		}
		return d.via.Read(register, 0xff, pins), nil
	}
	d.via.Write(register, data)
	if register != 0 && register != 2 {
		return 0, nil
	}
	lines := (d.via.PortB | ^d.via.DirectionB) & cudaHandshake
	previous := d.host
	d.host = lines
	if lines == previous {
		return 0, nil
	}
	d.shiftAt, d.shiftByte = now+20, 0
	switch {
	case lines&cudaTransfer == 0:
		data, outgoing := d.via.ShiftOutput()
		if outgoing {
			if d.commandLen == len(d.command) {
				return 0, fmt.Errorf("CUDA command exceeds %d bytes", len(d.command))
			}
			d.command[d.commandLen] = data
			d.commandLen++
		} else if d.responseIndex < d.responseLen {
			d.shiftByte = d.response[d.responseIndex]
			d.responseIndex++
			d.request = d.hasResponse()
		} else if d.spdSlot != 0 {
			slot := d.spdSlot - 1
			d.shiftByte = d.spd[slot][d.spdIndex[slot]]
			d.spdIndex[slot]++
		} else if d.memoryRead {
			d.shiftByte = d.readMemory(d.memoryAddress)
			d.memoryAddress = (d.memoryAddress + 1) & cudaAddressMask
		}
	case previous&cudaTransfer == 0:
		d.request = false
		if d.commandLen != 0 {
			if err := d.respond(now); err != nil {
				return 0, err
			}
			// The outbound completion interrupt announces the reply.
			// TREQ must already be asserted when the driver handles it.
			d.announceResponse = true
		} else {
			d.responseLen, d.spdSlot = 0, 0
			d.memoryRead = false
		}
	default:
		// With TIP inactive, TREQ follows TACK through the sync cycle.
		d.request = lines&cudaAcknowledge == 0
	}
	return 0, nil
}

func (d *cuda) hasResponse() bool {
	return d.responseIndex < d.responseLen || d.spdSlot != 0 || d.memoryRead
}

func (d *cuda) readMemory(address uint16) byte {
	switch {
	case address >= cudaROMBase && len(d.firmware) != 0:
		return d.firmware[address-cudaROMBase]
	case address >= 0x100 && address < 0x200:
		return d.pram[address-0x100]
	case address >= cudaRAMBase && address < 0x100:
		return d.workRAM[address-cudaRAMBase]
	default:
		return 0xff
	}
}

func (d *cuda) writeMemory(address uint16, data byte) {
	switch {
	case address >= 0x100 && address < 0x200:
		d.pram[address-0x100] = data
	case address >= cudaRAMBase && address < 0x100:
		d.workRAM[address-cudaRAMBase] = data
	}
}

func (d *cuda) respond(now uint64) error {
	command := d.command[:d.commandLen]
	d.commandLen = 0
	d.memoryRead = false
	if len(command) < 2 {
		return fmt.Errorf("unsupported CUDA packet %x", command)
	}
	if command[0] == 0 { // ADB: this iMac has no attached ADB peripherals.
		status := byte(2) // No device responded.
		if command[1]&15 == 0 {
			status = 0 // Bus reset completes even on an empty bus.
		}
		d.response[0], d.response[1], d.response[2] = 0, status, command[1]
		d.responseLen, d.responseIndex, d.spdSlot = 3, 0, 0
		return nil
	}
	if command[0] != 1 {
		return fmt.Errorf("unsupported CUDA packet %x", command)
	}
	d.response[0], d.response[1], d.response[2] = 1, 0, command[1]
	d.responseLen, d.responseIndex, d.spdSlot = 3, 0, 0
	switch command[1] {
	case 1: // Enable or disable bus poll packets.
		if len(command) != 3 {
			return fmt.Errorf("invalid CUDA autopoll packet %x", command)
		}
		d.autoPoll = command[2] != 0
	case 2: // Read successive 68HC05 addresses until the host ends the transfer.
		if len(command) != 4 {
			return fmt.Errorf("invalid CUDA memory read %x", command)
		}
		d.memoryAddress = binary.BigEndian.Uint16(command[2:]) & cudaAddressMask
		d.memoryRead = true
	case 7: // Read parameter RAM.
		if len(command) != 4 || command[2] != 0 {
			return fmt.Errorf("invalid CUDA parameter RAM read %x", command)
		}
		d.response[3] = d.pram[command[3]]
		d.responseLen++
	case 3: // Read real-time clock.
		if len(command) != 2 {
			return fmt.Errorf("invalid CUDA read-clock packet %x", command)
		}
		binary.BigEndian.PutUint32(d.response[3:], d.epoch+uint32(now/1000000))
		d.responseLen += 4
	case 8: // Write a byte to the 68HC05 address space.
		if len(command) != 5 {
			return fmt.Errorf("invalid CUDA memory write %x", command)
		}
		d.writeMemory(binary.BigEndian.Uint16(command[2:])&cudaAddressMask, command[4])
	case 12: // Write parameter RAM.
		if len(command) != 5 || command[2] != 0 {
			return fmt.Errorf("invalid CUDA parameter RAM write %x", command)
		}
		d.pram[command[3]] = command[4]
	case 0x13: // Set the controller's file-server mode flag.
		if len(command) != 3 {
			return fmt.Errorf("invalid CUDA file-server mode packet %x", command)
		}
		flags := &d.workRAM[cudaServerFlags-cudaRAMBase]
		*flags &^= 1 << 2
		if command[2] != 0 {
			*flags |= 1 << 2
		}
	case 0x14: // Set the interval for automatic ADB polling.
		if len(command) != 3 {
			return fmt.Errorf("invalid CUDA poll period packet %x", command)
		}
		d.writeMemory(cudaPollPeriod, command[2])
	case 0x16: // Read the current interval for automatic ADB polling.
		if len(command) != 2 {
			return fmt.Errorf("invalid CUDA read-poll-period packet %x", command)
		}
		d.response[3] = d.readMemory(cudaPollPeriod)
		d.responseLen++
	case 0x19: // Set the addresses eligible for ADB polling.
		if len(command) != 4 {
			return fmt.Errorf("invalid CUDA ADB device list %x", command)
		}
		d.adbMask = binary.BigEndian.Uint16(command[2:])
	case 0x1a: // Read the ADB polling mask.
		if len(command) != 2 {
			return fmt.Errorf("invalid CUDA read-device-list packet %x", command)
		}
		binary.BigEndian.PutUint16(d.response[3:], d.adbMask)
		d.responseLen += 2
	case 0x1b: // Configure asynchronous RTC notifications.
		if len(command) != 3 || command[2] > 3 {
			return fmt.Errorf("invalid CUDA one-second mode %x", command)
		}
		d.secondMode, d.lastSecond, d.fullSecond = command[2], now/1000000, true
	case 9: // Set real-time clock.
		if len(command) != 6 {
			return fmt.Errorf("invalid CUDA set-clock packet %x", command)
		}
		d.epoch = binary.BigEndian.Uint32(command[2:]) - uint32(now/1000000)
	case 0x21: // Enable or disable asynchronous power messages.
		if len(command) != 3 {
			return fmt.Errorf("invalid CUDA power-message packet %x", command)
		}
		d.powerMessages = command[2] != 0
	case 0x24: // Reload the timer serviced by the original Cuda 3.02 RTI handler.
		if len(command) != 3 {
			return fmt.Errorf("invalid CUDA timer tickle packet %x", command)
		}
		d.writeMemory(cudaTickleCount, command[2])
	case 0x22, 0x25: // Simple and combined I²C transactions.
		if !d.i2c(command) {
			d.response[0], d.response[1], d.response[2], d.response[3] = 2, 5, 1, command[1]
			d.responseLen = 4
		}
	default:
		return fmt.Errorf("unsupported CUDA command %x", command)
	}
	return nil
}

func (d *cuda) i2c(command []byte) bool {
	if len(command) < 3 {
		return false
	}
	device := command[2] >> 1
	if device < 0x50 || device > 0x51 || d.spd[device-0x50][0] == 0 {
		return false
	}
	slot := device - 0x50
	if command[1] == 0x25 {
		if len(command) != 5 || command[2]&1 != 0 || command[2]|1 != command[4] {
			return false
		}
		d.spdIndex[slot], d.spdSlot = command[3], slot+1
		return true
	}
	if command[2]&1 != 0 {
		if len(command) != 3 {
			return false
		}
		d.spdSlot = slot + 1
		return true
	}
	// The DIMM identification EEPROMs are read-only. A write with a
	// single byte sets the next read address.
	if len(command) == 4 {
		d.spdIndex[slot] = command[3]
	}
	return len(command) <= 4
}
