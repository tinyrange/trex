package cc

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/tinyrange/trex/vmm"
)

func TestPCVirtioGPUControlQueue(t *testing.T) {
	p, _ := dmaTestPC(t)
	p.cpu = &nvmeMSICPU{}
	if err := p.attachVirtioPCIGPU(false); err != nil {
		t.Fatal(err)
	}
	pciID, err := p.pciBIOSConfig(pcVirtioGPUSlot<<3, 0, 4, false, 0)
	if err != nil || pciID != 0x10501af4 {
		t.Fatalf("GPU PCI identity = %#x, %v", pciID, err)
	}
	transport := p.virtioGPUPCI
	config := transport.options.DeviceConfig()
	if scanouts, capsets := binary.LittleEndian.Uint32(config[8:]), binary.LittleEndian.Uint32(config[12:]); scanouts != 1 || capsets != 0 {
		t.Fatalf("GPU config = %d scanouts, %d capsets", scanouts, capsets)
	}
	command := make([]byte, 24)
	binary.LittleEndian.PutUint32(command, 0x0100) // GET_DISPLAY_INFO
	response := make([]byte, 408)
	n, ready, err := transport.options.QueueRequest(0, []virtioBuffer{
		{data: command[:8]}, {data: command[8:]},
		{data: response[:32], write: true}, {data: response[32:], write: true},
	})
	if err != nil || !ready || n != uint32(len(response)) {
		t.Fatalf("control response = %d bytes, ready %v, %v", n, ready, err)
	}
	code := binary.LittleEndian.Uint32(response)
	width, height := binary.LittleEndian.Uint32(response[32:]), binary.LittleEndian.Uint32(response[36:])
	if code != 0x1101 || width != 1280 || height != 720 {
		t.Fatalf("display info = %#x, %dx%d", code, width, height)
	}
}

func TestPCVirtioDisksUseIndependentPCIFunctions(t *testing.T) {
	p, _ := dmaTestPC(t)
	p.cpu = &nvmeMSICPU{}
	disks := []vmm.Disk{
		{Device: p.disk.Device, Bus: "virtio", Unit: 0, ReadOnly: true},
		{Device: p.disk.Device, Bus: "virtio", Unit: 3},
	}
	if err := p.attachVirtioDisks(disks); err != nil {
		t.Fatal(err)
	}
	config := func(slot uint16, offset uint16, write bool, value uint32) uint32 {
		t.Helper()
		got, err := p.pciBIOSConfig(slot<<3, offset, 4, write, value)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := config(0, 8, false, 0); got>>16 != 0x0600 {
		t.Fatalf("host bridge class = %#x", got)
	}
	for _, slot := range []uint16{pcVirtioDiskSlot, pcVirtioDiskSlot + 3} {
		if got := config(slot, 0, false, 0); got != 0x10421af4 {
			t.Fatalf("slot %d identity = %#x", slot, got)
		}
	}
	if got := config(pcVirtioDiskSlot+1, 0, false, 0); got != 0xffffffff {
		t.Fatalf("empty slot identity = %#x", got)
	}
	config(pcVirtioDiskSlot, 0x10, true, 0xffffffff)
	if got := config(pcVirtioDiskSlot, 0x10, false, 0); got != 0xffff0000 {
		t.Fatalf("BAR size probe = %#x", got)
	}
	if got := config(pcVirtioDiskSlot+3, 0x10, false, 0); got != pcVirtioDiskMemory+3*pcVirtioBARSize {
		t.Fatalf("second disk BAR = %#x", got)
	}
	if first, second := p.virtioDisks[0].offered(0), p.virtioDisks[3].offered(0); first&(1<<5) == 0 || second&(1<<5) != 0 {
		t.Fatalf("read-only feature: first=%#x second=%#x", first, second)
	}
}

func TestPCVirtioConsoleChannels(t *testing.T) {
	p, _ := dmaTestPC(t)
	p.cpu = &nvmeMSICPU{}
	for i := range 20 {
		if err := p.attachVirtioConsole(fmt.Sprintf("hvc%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	first, second := p.virtioConsoles[0], p.virtioConsoles[1]
	id, err := p.pciBIOSConfig((pcVirtioConsoleSlot<<3)|1, 0, 4, false, 0)
	if err != nil || id != 0x10431af4 {
		t.Fatalf("console PCI ID %#x, %v", id, err)
	}
	for i, console := range p.virtioConsoles {
		bdf := uint16(pcVirtioConsoleSlot<<3) + uint16(i)
		got := p.virtioDeviceAtConfig(0x80000000 | uint32(bdf)<<8)
		if got != console.virtioPCI {
			t.Fatalf("hvc%d has no independent PCI function at BDF %#x", i, bdf)
		}
		if i%8 == 0 && console.config[0xe]&0x80 == 0 {
			t.Fatalf("hvc%d header hides subsequent functions", i)
		}
	}
	if n, err := first.transfer([]byte("abc"), true); n != 3 || err != nil {
		t.Fatalf("host write %d, %v", n, err)
	}
	rx := []virtioBuffer{{data: make([]byte, 1), write: true}, {data: make([]byte, 3), write: true}}
	if _, ready, err := second.request(0, rx); ready || err != nil {
		t.Fatalf("empty peer received input: ready=%v, %v", ready, err)
	}
	if n, ready, err := first.request(0, rx); n != 3 || !ready || err != nil || string(rx[0].data) != "a" || string(rx[1].data) != "bc\x00" {
		t.Fatalf("scatter receive %v, %d, ready=%v, %v", rx, n, ready, err)
	}
	tx := []virtioBuffer{{data: make([]byte, consoleCapacity)}, {data: []byte("end")}}
	if _, ready, err := first.request(1, tx); ready || err != nil {
		t.Fatalf("full channel ready=%v, %v", ready, err)
	}
	if n, err := first.transfer(make([]byte, consoleCapacity), false); n != consoleCapacity || err != nil {
		t.Fatalf("host drain %d, %v", n, err)
	}
	if _, ready, err := first.request(1, tx); !ready || err != nil {
		t.Fatalf("transmit retry ready=%v, %v", ready, err)
	}
	var tail [4]byte
	if n, err := first.transfer(tail[:], false); n != 3 || err != nil || string(tail[:n]) != "end" {
		t.Fatalf("retry duplicated or dropped bytes: %q, %d, %v", tail, n, err)
	}
	if _, _, err := first.request(1, rx); err == nil {
		t.Fatal("transmit accepted writable descriptor")
	}
}
