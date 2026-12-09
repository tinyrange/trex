package usb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

type ohciTestRAM []byte

func (m ohciTestRAM) ReadUSB(address uint32, data []byte) error {
	if uint64(address)+uint64(len(data)) > uint64(len(m)) {
		return fmt.Errorf("read outside test RAM")
	}
	copy(data, m[address:])
	return nil
}

func (m ohciTestRAM) WriteUSB(address uint32, data []byte) error {
	if uint64(address)+uint64(len(data)) > uint64(len(m)) {
		return fmt.Errorf("write outside test RAM")
	}
	copy(m[address:], data)
	return nil
}

func (m ohciTestRAM) words(at int, values ...uint32) {
	for i, value := range values {
		binary.LittleEndian.PutUint32(m[at+4*i:], value)
	}
}

func (m ohciTestRAM) word(at int) uint32 { return binary.LittleEndian.Uint32(m[at:]) }

func TestOHCIRootPortPowerCycleReportsAttachment(t *testing.T) {
	h := NewOHCI()
	const powerGood = 10 << 24 // 20 ms.
	h.Write(hcHubDescriptorA*4, powerGood|2, 1)
	h.Write(hcControl*4, hcOperational, 1)
	h.Write(hcInterruptEnable*4, hcIRQMaster|hcIRQPort, 1)
	h.Write(hcHubStatus*4, hubClearPower, 2)
	for port := uint32(hcPort1); port <= hcPort2; port++ {
		if status := h.Read(port*4, 2); status != portConnectedChange {
			t.Fatalf("powered-off port %d status %#x", port, status)
		}
		h.Write(port*4, portChanges, 3)
	}
	h.Write(hcInterruptStatus*4, hcIRQPort, 3)
	h.Write(hcHubStatus*4, hubSetPower, 4)
	h.Poll(20003, nil, false)
	if status := h.Read(hcPort1*4, 20003); status != portPower || h.Interrupt() {
		t.Fatalf("port attached before power was stable: %#x", status)
	}
	h.Poll(20004, nil, false)
	if status := h.Read(hcPort1*4, 20004); status != portPower|portLowSpeed|portConnected|portConnectedChange || !h.Interrupt() {
		t.Fatalf("power-up did not signal connection: %#x", status)
	}
	h.Write(hcControl*4, 0, 20005)
	if descriptor := h.Read(hcHubDescriptorA*4, 20005); descriptor != powerGood|2 {
		t.Fatalf("bus reset lost the programmed power mode: %#x", descriptor)
	}
	if status := h.Read(hcPort1*4, 20005); status != 0 {
		t.Fatalf("switched port was powered during reset: %#x", status)
	}
}

func TestOHCIPortPowerSwitchRespectsHubMask(t *testing.T) {
	h := NewOHCI()
	h.Write(hcHubDescriptorA*4, hubPerPortPower|2, 1)
	h.Write(hcHubDescriptorB*4, 1<<17, 1)
	h.Write(hcHubStatus*4, hubClearPower, 2)
	if h.Read(hcPort1*4, 2)&portPower == 0 || h.Read(hcPort2*4, 2)&portPower != 0 {
		t.Fatal("global power command did not skip the individually switched port")
	}
	h.Write(hcPort1*4, portLowSpeed, 3) // Write bit 9 to clear power.
	h.Write(hcPort2*4, portPower, 3)
	if h.Read(hcPort1*4, 3)&portPower != 0 || h.Read(hcPort2*4, 3)&portPower != 0 {
		t.Fatal("individual power commands acted on the wrong ports")
	}
}

func TestOHCIControlTransferAndKeyboardReports(t *testing.T) {
	h := NewOHCI()
	mem := make(ohciTestRAM, 0x8000)
	const hcca, ed, setup, data, status, tail = 0x1000, 0x2000, 0x2100, 0x2110, 0x2120, 0x2130
	const setupBuffer = 0x3000
	now := uint64(1)
	write := func(reg, value uint32) { h.Write(reg*4, value, now) }
	frame := func() {
		t.Helper()
		now += 1000
		h.Poll(now, mem, true)
		if h.Fault() != "" {
			t.Fatal(h.Fault())
		}
	}
	write(hcPort1, portReset)
	write(hcHCCA, hcca)
	write(hcControl, hcOperational|hcListControl)
	write(hcInterruptEnable, hcIRQMaster|hcIRQPort|hcIRQDone)
	for i := 0; i < 9; i++ {
		frame()
	}
	if port := h.Read(hcPort1*4, now); port&portReset == 0 || port&portEnabled != 0 {
		t.Fatalf("root port failed to hold reset: %#x", port)
	}
	frame()
	if port := h.Read(hcPort1*4, now); port&portEnabled == 0 || port&(1<<20) == 0 || !h.Interrupt() {
		t.Fatalf("root port failed to enable or signal completion: %#x", port)
	}
	write(hcInterruptStatus, hcIRQPort)
	write(hcPort1, portChanges)

	// GET_DESCRIPTOR crosses from the end of one page into a noncontiguous
	// second page. It requires three 8-byte-or-smaller data packets.
	mem.words(ed, 8<<16|1<<13, tail, setup, 0)
	mem.words(setup, 0xf0000000|7<<21|2<<24, setupBuffer, data, setupBuffer+7)
	mem.words(data, 0xf0000000|7<<21|2<<19|3<<24, 0x3ffc, status, 0x600d)
	mem.words(status, 0xf0000000|1<<19|3<<24, 0, tail, 0)
	copy(mem[setupBuffer:], []byte{0x80, 6, 0, 1, 0, 0, 18, 0})
	write(hcControlHead, ed)
	write(hcCommand, hcControlReady)
	frame()
	actual := append(bytes.Clone(mem[0x3ffc:0x4000]), mem[0x6000:0x600e]...)
	want := []byte{18, 1, 0x10, 1, 0, 0, 0, 8, 0x34, 0x12, 0x10, 0xcc, 0, 1, 1, 2, 0, 1}
	if !bytes.Equal(actual, want) || mem.word(hcca+0x84) != status || mem.word(status+8) != data ||
		mem.word(data+8) != setup || mem.word(data+4) != 0 || mem.word(ed+8)&^15 != tail || !h.Interrupt() {
		t.Fatalf("OHCI descriptor transfer or reverse completion chain failed: %x", actual)
	}
	write(hcInterruptStatus, hcIRQDone)
	if h.Interrupt() {
		t.Fatal("OHCI completion remained asserted after acknowledgement")
	}

	control := func(request byte, device, value uint32) {
		t.Helper()
		mem.words(ed, 8<<16|1<<13|device, tail, setup, 0)
		mem.words(setup, 0xf0000000|7<<21|2<<24, setupBuffer, status, setupBuffer+7)
		mem.words(status, 0xf0000000|2<<19|3<<24, 0, tail, 0)
		copy(mem[setupBuffer:], []byte{0, request, byte(value), 0, 0, 0, 0, 0})
		write(hcCommand, hcControlReady)
		frame()
		if mem.word(status)>>28 != 0 || mem.word(ed+8)&^15 != tail {
			t.Fatal("control status did not complete")
		}
		write(hcInterruptStatus, hcIRQDone)
	}
	control(5, 0, 7)
	control(9, 7, 1)
	if h.Devices() != [2]bool{true, false} {
		t.Fatal("keyboard did not enumerate independently of the mouse")
	}

	write(hcControl, hcOperational|hcListPeriodic)
	report := func() []byte {
		t.Helper()
		index := (int(h.Read(hcFrameNumber*4, now)) + 1) & 31
		mem.words(hcca+4*index, ed)
		mem.words(ed, 8<<16|1<<13|2<<11|1<<7|7, tail, data, 0)
		mem.words(data, 0xf0000000|1<<18, 0x4000, tail, 0x4007)
		frame()
		if mem.word(ed+8)&^15 != tail || mem.word(data)>>28 != 0 || !h.Interrupt() {
			t.Fatal("interrupt IN did not deliver the keyboard report")
		}
		write(hcInterruptStatus, hcIRQDone)
		return bytes.Clone(mem[0x4000:0x4008])
	}
	report() // Initial neutral state.
	if err := h.Key("meta", true); err != nil {
		t.Fatal(err)
	}
	if err := h.Key("n", true); err != nil {
		t.Fatal(err)
	}
	if first, second := report(), report(); first[0] != 8 || first[2] != 0 || second[0] != 8 || second[2] != 17 {
		t.Fatalf("keyboard transitions lost: %x %x", first, second)
	}
}

func TestOHCIBadDescriptorRaisesUnrecoverableError(t *testing.T) {
	h := NewOHCI()
	mem := make(ohciTestRAM, 0x4000)
	const now = 100
	h.Write(hcHCCA*4, 0x1000, now)
	h.Write(hcControlHead*4, 0x5000, now)
	h.Write(hcCommand*4, hcControlReady, now)
	h.Write(hcInterruptEnable*4, hcIRQMaster|hcIRQError, now)
	h.Write(hcControl*4, hcOperational|hcListControl, now)
	h.Poll(now+1000, mem, true)
	if h.Fault() == "" || !h.Interrupt() || h.Read(hcControl*4, now+1000)&hcState != hcSuspend {
		t.Fatal("invalid descriptor did not halt the OHCI controller and raise UE")
	}
}

func TestOHCIBusResetDetectsDevicesAgainAfterFirmwareHandoff(t *testing.T) {
	h := NewOHCI()
	const now = 100
	h.Write(hcControl*4, hcOperational, now)
	h.Write(hcPort1*4, portEnabled|portChanges, now)
	h.devices[0].address = 1
	h.devices[0].configuration = 1
	h.Write(hcCommand*4, 1, now+100)
	if h.devices[0].Address() != 1 || !h.devices[0].Configured() || h.Read(hcPort1*4, now+100)&portEnabled == 0 {
		t.Fatal("HcCommandStatus software reset reset the downstream device")
	}
	h.Write(hcControl*4, 0, now+200)
	if h.devices[0].Address() != 0 || h.devices[0].Configured() {
		t.Fatal("UsbReset left the firmware's downstream address and configuration")
	}
	if port := h.Read(hcPort1*4, now+200); port&portEnabled != 0 || port&portConnected == 0 || port&(1<<16) == 0 {
		t.Fatalf("reset port lacks a fresh connection change: %#x", port)
	}
	h.Write(hcControl*4, hcOperational, now+50000)
	h.Write(hcInterruptEnable*4, hcIRQMaster|hcIRQPort, now+50000)
	if !h.Interrupt() {
		t.Fatal("new USB driver did not see the downstream change")
	}
}
