package usb

import (
	"encoding/binary"
	"fmt"
	"slices"
)

const (
	hcRevision = iota
	hcControl
	hcCommand
	hcInterruptStatus
	hcInterruptEnable
	hcInterruptDisable
	hcHCCA
	hcPeriodicCurrent
	hcControlHead
	hcControlCurrent
	hcBulkHead
	hcBulkCurrent
	hcDoneHead
	hcFrameInterval
	hcFrameRemaining
	hcFrameNumber
	hcPeriodicStart
	hcLowSpeedThreshold
	hcHubDescriptorA
	hcHubDescriptorB
	hcHubStatus
	hcPort1
	hcPort2
)

const (
	hcListPeriodic      = 1 << 2
	hcListControl       = 1 << 4
	hcListBulk          = 1 << 5
	hcState             = 3 << 6
	hcOperational       = 2 << 6
	hcSuspend           = 3 << 6
	hcRouting           = 1 << 8
	hcControlReady      = 1 << 1
	hcBulkReady         = 1 << 2
	hcIRQDone           = 1 << 1
	hcIRQStart          = 1 << 2
	hcIRQError          = 1 << 4
	hcIRQOverflow       = 1 << 5
	hcIRQPort           = 1 << 6
	hcIRQMaster         = 1 << 31
	portConnected       = 1 << 0
	portEnabled         = 1 << 1
	portSuspended       = 1 << 2
	portReset           = 1 << 4
	portPower           = 1 << 8
	portLowSpeed        = 1 << 9
	portConnectedChange = 1 << 16
	portEnabledChange   = 1 << 17
	portChanges         = 0x1f << 16
	hubPerPortPower     = 1 << 8
	hubNoPowerSwitch    = 1 << 9
	hubClearPower       = 1 << 0
	hubSetPower         = 1 << 16
)

// OHCIMemory reads and writes guest physical bytes on the controller's bus.
type OHCIMemory interface {
	ReadUSB(address uint32, data []byte) error
	WriteUSB(address uint32, data []byte) error
}

// OHCI implements little-endian OHCI 1.0 host registers and general transfer
// descriptors, with two downstream ports for built-in low-speed HID devices.
// Its clock and DMA backing are supplied by the machine on each call.
type OHCI struct {
	registers        [hcPort2 + 1]uint32
	devices          [2]*HID
	portResetAt      [2]uint64
	portPowerAt      [2]uint64
	frameAt          uint64
	doneAfter        byte
	fault            string
	interruptReports [2]InterruptCompletion
}

func NewOHCI() *OHCI {
	h := &OHCI{}
	h.reset()
	h.registers[hcControl] = 0
	h.registers[hcHubDescriptorA] = 2 | hubNoPowerSwitch
	h.resetRootHub()
	return h
}

func (h *OHCI) resetRootHub() {
	h.registers[hcHubStatus] = 0
	for i := range h.devices {
		h.devices[i] = newBootHID(i)
		h.portResetAt[i], h.portPowerAt[i] = 0, 0
		h.registers[hcPort1+i] = 0
		if h.registers[hcHubDescriptorA]&hubNoPowerSwitch != 0 {
			h.registers[hcPort1+i] = portPower
			h.connectPort(i)
		}
	}
}

func (h *OHCI) connectPort(index int) {
	h.registers[hcPort1+index] |= portConnected | portLowSpeed | portConnectedChange
	h.registers[hcInterruptStatus] |= hcIRQPort
}

func newBootHID(port int) *HID {
	if port == 0 {
		return NewHID(false)
	}
	return NewMouse()
}

func (h *OHCI) Clone() *OHCI {
	state := *h
	for i, device := range h.devices {
		state.devices[i] = device.Clone()
	}
	return &state
}

func (h *OHCI) Key(name string, down bool) error { return h.devices[0].Key(name, down) }
func (h *OHCI) Mouse(x, y int, buttons byte) error {
	return h.devices[1].Move(x, y, buttons)
}

func (h *OHCI) Devices() [2]bool {
	return [2]bool{h.devices[0].Configured(), h.devices[1].Configured()}
}

type PortHIDState struct {
	Address       byte
	Reports       uint64
	Pending       int
	Requests      []ControlRequest
	LastInterrupt InterruptCompletion
}

type InterruptCompletion struct {
	Frame, HCCA, ED, TD            uint32
	Microseconds                   uint64
	Requested, Received, Condition int
}

func (h *OHCI) HIDState() [2]PortHIDState {
	var ports [2]PortHIDState
	for i, device := range h.devices {
		ports[i] = PortHIDState{
			Address: device.Address(), Reports: device.Reports(),
			Pending: device.PendingReports(), Requests: slices.Clone(device.trace), LastInterrupt: h.interruptReports[i],
		}
	}
	return ports
}

func (h *OHCI) Fault() string { return h.fault }

func (h *OHCI) Interrupt() bool {
	enabled := h.registers[hcInterruptEnable]
	return enabled&hcIRQMaster != 0 && h.registers[hcInterruptStatus]&enabled != 0 &&
		h.registers[hcControl]&hcRouting == 0
}

func (h *OHCI) reset() {
	control := h.registers[hcControl] & hcRouting
	root := h.registers[hcHubDescriptorA:]
	saved := [5]uint32(root)
	clear(h.registers[:])
	copy(root, saved[:])
	h.registers[hcRevision] = 0x10
	h.registers[hcControl] = control | hcSuspend
	h.registers[hcFrameInterval] = 0x2edf
	h.registers[hcLowSpeedThreshold] = 0x628
	h.frameAt, h.doneAfter, h.fault = 0, 7, ""
}

func (h *OHCI) Read(offset uint32, now uint64) uint32 {
	reg := offset / 4
	if reg >= uint32(len(h.registers)) || offset&3 != 0 {
		return 0
	}
	switch reg {
	case hcInterruptDisable:
		return h.registers[hcInterruptEnable]
	case hcFrameRemaining:
		if h.registers[hcControl]&hcState == hcOperational && now < h.frameAt {
			ticks := uint32((h.frameAt - now) * 12)
			return h.registers[hcFrameInterval]&(1<<31) | min(ticks, h.registers[hcFrameInterval]&0x3fff)
		}
	}
	return h.registers[reg]
}

func (h *OHCI) Write(offset, value uint32, now uint64) {
	reg := offset / 4
	if reg >= uint32(len(h.registers)) || offset&3 != 0 {
		return
	}
	switch reg {
	case hcControl:
		old := h.registers[reg]
		h.registers[reg] = value & 0x7ff
		if old&hcState != 0 && value&hcState == 0 {
			// UsbReset drives reset signaling on the bus. HcCommandStatus
			// software reset takes a different path and preserves the hub.
			h.resetRootHub()
		} else if old&hcState != hcOperational && value&hcState == hcOperational {
			h.frameAt = now + 1000
			for _, port := range h.registers[hcPort1:] {
				if port&portChanges != 0 {
					h.registers[hcInterruptStatus] |= hcIRQPort
				}
			}
		}
	case hcCommand:
		if value&1 != 0 {
			h.reset()
		} else {
			h.registers[reg] |= value & (hcControlReady | hcBulkReady)
		}
	case hcInterruptStatus:
		h.registers[reg] &^= value
	case hcInterruptEnable:
		h.registers[reg] |= value & 0xc000007f
	case hcInterruptDisable:
		h.registers[hcInterruptEnable] &^= value
	case hcHCCA:
		h.registers[reg] = value &^ 0xff
	case hcControlHead, hcControlCurrent, hcBulkHead, hcBulkCurrent:
		h.registers[reg] = value &^ 15
	case hcFrameInterval, hcPeriodicStart, hcLowSpeedThreshold, hcHubDescriptorB:
		h.registers[reg] = value
	case hcHubDescriptorA:
		h.registers[reg] = value&0xff001b00 | 2
		if value&hubNoPowerSwitch != 0 {
			for index := range h.devices {
				h.setPortPower(index, true, now)
			}
		}
	case hcHubStatus:
		if value&(1<<15) != 0 {
			h.registers[reg] |= 1 << 15
		}
		if value&(1<<31) != 0 {
			h.registers[reg] &^= 1 << 15
		}
		if h.registers[hcHubDescriptorA]&hubNoPowerSwitch == 0 && value&(hubSetPower|hubClearPower) != 0 {
			for index := range h.devices {
				if !h.portHasPowerSwitch(index) {
					h.setPortPower(index, value&hubSetPower != 0, now)
				}
			}
		}
	case hcPort1, hcPort2:
		h.writePort(int(reg-hcPort1), value, now)
	}
}

func (h *OHCI) portHasPowerSwitch(index int) bool {
	return h.registers[hcHubDescriptorA]&hubPerPortPower != 0 &&
		h.registers[hcHubDescriptorB]&(1<<uint(17+index)) != 0
}

func (h *OHCI) setPortPower(index int, enabled bool, now uint64) {
	port := &h.registers[hcPort1+index]
	if (*port&portPower != 0) == enabled {
		return
	}
	if enabled {
		*port |= portPower
		delay := uint64(h.registers[hcHubDescriptorA]>>24) * 2000
		if delay == 0 {
			h.connectPort(index)
		} else {
			h.portPowerAt[index] = now + delay
		}
		return
	}
	h.portResetAt[index], h.portPowerAt[index] = 0, 0
	h.devices[index] = newBootHID(index)
	if *port&portConnected != 0 {
		*port |= portConnectedChange
	}
	if *port&portEnabled != 0 {
		*port |= portEnabledChange
	}
	*port &^= portPower | portConnected | portLowSpeed | portEnabled | portSuspended | portReset
	h.registers[hcInterruptStatus] |= hcIRQPort
}

func (h *OHCI) writePort(index int, value uint32, now uint64) {
	port := &h.registers[hcPort1+index]
	*port &^= value & portChanges
	if h.registers[hcHubDescriptorA]&hubNoPowerSwitch == 0 && h.portHasPowerSwitch(index) && value&(portPower|portLowSpeed) != 0 {
		h.setPortPower(index, value&portPower != 0, now)
	}
	if value&portConnected != 0 {
		*port &^= portEnabled
	}
	if *port&portConnected == 0 {
		if value&(portEnabled|portSuspended|portReset) != 0 {
			*port |= portConnectedChange
			h.registers[hcInterruptStatus] |= hcIRQPort
		}
		return
	}
	if value&portEnabled != 0 {
		*port |= portEnabled
	}
	if value&portSuspended != 0 && *port&portEnabled != 0 {
		*port |= portSuspended
	}
	if value&8 != 0 {
		*port &^= portSuspended
	}
	if value&portReset != 0 && h.portResetAt[index] == 0 {
		*port |= portReset
		*port &^= portEnabled | portSuspended
		h.portResetAt[index] = now + 10000
	}
}

// Poll advances root port timers and services USB frames against a
// microsecond clock. The two HID ports remain attached across HC reset.
func (h *OHCI) Poll(now uint64, memory OHCIMemory, dma bool) {
	for index, deadline := range h.portPowerAt {
		if deadline != 0 && now >= deadline {
			h.portPowerAt[index] = 0
			h.connectPort(index)
		}
	}
	for i, deadline := range h.portResetAt {
		if deadline == 0 || now < deadline {
			continue
		}
		h.portResetAt[i] = 0
		port := &h.registers[hcPort1+i]
		*port = *port&^portReset | portEnabled | 1<<20
		h.devices[i] = newBootHID(i)
		h.registers[hcInterruptStatus] |= hcIRQPort
	}
	if h.registers[hcControl]&hcState != hcOperational || now < h.frameAt {
		return
	}
	// Keep frame time current across idle jumps. Empty elapsed frames have
	// no packet or descriptor effects to replay.
	frames := (now-h.frameAt)/1000 + 1
	h.frameAt += frames * 1000
	old := uint64(h.registers[hcFrameNumber])
	number := old + frames
	h.registers[hcFrameNumber] = uint32(number) & 0xffff
	h.registers[hcInterruptStatus] |= hcIRQStart
	if number>>15 != old>>15 {
		h.registers[hcInterruptStatus] |= hcIRQOverflow
	}
	if !dma || h.registers[hcHCCA] == 0 {
		return
	}
	if err := h.frame(memory); err != nil {
		h.fault = err.Error()
		h.registers[hcInterruptStatus] |= hcIRQError
		h.registers[hcControl] = h.registers[hcControl]&^hcState | hcSuspend
	}
}

func (h *OHCI) frame(memory OHCIMemory) error {
	r := &h.registers
	if err := writeOHCIWord(memory, r[hcHCCA]+0x80, r[hcFrameNumber]); err != nil {
		return err
	}
	if r[hcControl]&hcListPeriodic != 0 {
		start, err := readOHCIWord(memory, r[hcHCCA]+4*(r[hcFrameNumber]&31))
		if err != nil {
			return err
		}
		if _, err := h.runList(memory, start, hcPeriodicCurrent); err != nil {
			return err
		}
	}
	for _, list := range [...]struct {
		enable, ready uint32
		head, current int
	}{{hcListControl, hcControlReady, hcControlHead, hcControlCurrent}, {hcListBulk, hcBulkReady, hcBulkHead, hcBulkCurrent}} {
		if r[hcControl]&list.enable == 0 || r[hcCommand]&list.ready == 0 {
			continue
		}
		start := r[list.current]
		if start == 0 {
			start = r[list.head]
		}
		pending, err := h.runList(memory, start, list.current)
		if err != nil {
			return err
		}
		if !pending {
			r[hcCommand] &^= list.ready
		}
	}
	if h.doneAfter == 0 && r[hcDoneHead] != 0 && r[hcInterruptStatus]&hcIRQDone == 0 {
		address := r[hcDoneHead]
		if r[hcInterruptStatus]&r[hcInterruptEnable] != 0 {
			address |= 1
		}
		if err := writeOHCIWord(memory, r[hcHCCA]+0x84, address); err != nil {
			return err
		}
		r[hcDoneHead] = 0
		r[hcInterruptStatus] |= hcIRQDone
		h.doneAfter = 7
	} else if h.doneAfter > 0 && h.doneAfter < 7 {
		h.doneAfter--
	}
	return nil
}

func (h *OHCI) runList(memory OHCIMemory, start uint32, current int) (bool, error) {
	pending := false
	packets := 256
	edAddr := start &^ 15
	for count := 0; edAddr != 0 && count < 256; count++ {
		h.registers[current] = edAddr
		var ed [16]byte
		if err := memory.ReadUSB(edAddr, ed[:]); err != nil {
			return false, err
		}
		control := binary.LittleEndian.Uint32(ed[:])
		tail := binary.LittleEndian.Uint32(ed[4:]) &^ 15
		head := binary.LittleEndian.Uint32(ed[8:])
		if control&(1<<14) == 0 {
			for head&1 == 0 && head&^15 != 0 && head&^15 != tail && packets > 0 {
				if control&(1<<15) != 0 {
					return false, fmt.Errorf("OHCI isochronous endpoint at %#x", edAddr)
				}
				before := head
				var err error
				head, err = h.runTransfer(memory, control, head, &packets)
				if err != nil {
					return false, err
				}
				if err := writeOHCIWord(memory, edAddr+8, head); err != nil {
					return false, err
				}
				if before&^15 == head&^15 {
					break // The device NAKed or needs another frame.
				}
			}
			pending = pending || head&1 == 0 && head&^15 != 0 && head&^15 != tail
		}
		edAddr = binary.LittleEndian.Uint32(ed[12:]) &^ 15
	}
	h.registers[current] = 0
	if edAddr != 0 {
		return false, fmt.Errorf("OHCI endpoint list does not terminate")
	}
	return pending, nil
}

func readOHCIWord(memory OHCIMemory, address uint32) (uint32, error) {
	var data [4]byte
	err := memory.ReadUSB(address, data[:])
	return binary.LittleEndian.Uint32(data[:]), err
}

func writeOHCIWord(memory OHCIMemory, address, value uint32) error {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	return memory.WriteUSB(address, data[:])
}
