package usb

import "encoding/binary"

const (
	ohciNoError        = 0
	ohciStall          = 4
	ohciNoResponse     = 5
	ohciUnexpectedPID  = 7
	ohciDataUnderrun   = 9
	ohciBufferOverrun  = 12
	ohciBufferUnderrun = 13
)

func (h *OHCI) device(address byte) (*HID, int) {
	for i, d := range h.devices {
		port := h.registers[hcPort1+i]
		if port&(portEnabled|portSuspended|portReset) == portEnabled && d.Address() == address {
			return d, i
		}
	}
	return nil, -1
}

func (h *OHCI) runTransfer(memory OHCIMemory, ed, head uint32, packets *int) (uint32, error) {
	address := head &^ 15
	var td [16]byte
	if err := memory.ReadUSB(address, td[:]); err != nil {
		return head, err
	}
	flags := binary.LittleEndian.Uint32(td[:])
	cursor := binary.LittleEndian.Uint32(td[4:])
	next := binary.LittleEndian.Uint32(td[8:]) &^ 15
	end := binary.LittleEndian.Uint32(td[12:])
	direction := ed >> 11 & 3
	if direction == 0 || direction == 3 {
		direction = flags >> 19 & 3
	}
	carry := head & 2
	if flags&(1<<25) != 0 {
		carry = flags >> 23 & 2
	}
	device, port := h.device(byte(ed & 127))
	endpoint := byte(ed >> 7 & 15)
	packetSize := int(ed >> 16 & 0x7ff)
	condition, complete := ohciNoError, false
	requested, received := ohciBufferSize(cursor, end), 0
	interruptAck := false
	var packet [1024]byte
	for *packets > 0 && !complete {
		*packets--
		remaining := ohciBufferSize(cursor, end)
		var length int
		switch {
		case remaining < 0 || packetSize >= len(packet) || packetSize == 0 && remaining != 0:
			condition, complete = ohciBufferOverrun, true
		case device == nil:
			condition, complete = ohciNoResponse, true
		case direction > 2:
			condition, complete = ohciUnexpectedPID, true
		default:
			length = min(packetSize, remaining)
		}
		if complete {
			break
		}
		data := packet[:length]
		pid := [...]byte{PIDSetup, PIDOut, PIDIn}[direction]
		if pid != PIDIn {
			if err := ohciBufferIO(memory, cursor, end, data, false); err != nil {
				return head, err
			}
		}
		n, result := device.Transaction(pid, endpoint, data)
		if result == NAK {
			break
		}
		if result == STALL {
			condition, complete = ohciStall, true
			break
		}
		if n < 0 || n > len(data) {
			condition, complete = ohciBufferUnderrun, true
			break
		}
		interruptAck = endpoint != 0 && pid == PIDIn
		received += n
		if pid == PIDIn {
			if err := ohciBufferIO(memory, cursor, end, data[:n], true); err != nil {
				return head, err
			}
		}
		carry ^= 2
		flags &^= 3 << 24 // Further transactions use the ED's toggle carry.
		if n == remaining {
			cursor, complete = 0, true
		} else {
			cursor = ohciAdvanceBuffer(cursor, end, n)
			if n < length {
				complete = true
				if flags&(1<<18) == 0 {
					condition = ohciDataUnderrun
				}
			}
		}
	}
	binary.LittleEndian.PutUint32(td[4:], cursor)
	if !complete {
		binary.LittleEndian.PutUint32(td[:], flags)
		return address | carry, memory.WriteUSB(address, td[:8])
	}
	binary.LittleEndian.PutUint32(td[:], flags&0x0fffffff|uint32(condition)<<28)
	binary.LittleEndian.PutUint32(td[8:], h.registers[hcDoneHead])
	if err := memory.WriteUSB(address, td[:12]); err != nil {
		return head, err
	}
	if interruptAck {
		h.interruptReports[port] = InterruptCompletion{
			Frame: h.registers[hcFrameNumber], HCCA: h.registers[hcHCCA], ED: ed, TD: address,
			Microseconds: h.frameAt - 1000,
			Requested:    requested, Received: received, Condition: condition,
		}
	}
	h.registers[hcDoneHead] = address
	h.doneAfter = min(h.doneAfter, byte(flags>>21&7))
	if condition != ohciNoError {
		next |= 1
	}
	return next | carry, nil
}

func ohciBufferSize(cursor, end uint32) int {
	if cursor == 0 {
		return 0
	}
	if cursor&^0xfff == end&^0xfff {
		return int(end&0xfff) - int(cursor&0xfff) + 1
	}
	return 0x1000 - int(cursor&0xfff) + int(end&0xfff) + 1
}

func ohciAdvanceBuffer(cursor, end uint32, count int) uint32 {
	first := 0x1000 - int(cursor&0xfff)
	if count < first {
		return cursor + uint32(count)
	}
	return end&^0xfff | uint32(count-first)
}

func ohciBufferIO(memory OHCIMemory, cursor, end uint32, data []byte, write bool) error {
	if len(data) == 0 {
		return nil
	}
	move := memory.ReadUSB
	if write {
		move = memory.WriteUSB
	}
	first := min(len(data), 0x1000-int(cursor&0xfff))
	if err := move(cursor, data[:first]); err != nil {
		return err
	}
	if first != len(data) {
		return move(end&^0xfff, data[first:])
	}
	return nil
}
