package cc

import (
	"errors"
	"fmt"

	"github.com/tinyrange/trex/channel"
)

// A single-port VirtIO console uses queue 0 for receive and 1 for transmit.
// Linux exposes each such PCI function as a separate hvc terminal.
const (
	pcVirtioConsoleSlot  = pcVirtioGPUSlot + 1
	pcVirtioConsoleCount = 32
	consoleCapacity      = 1 << 20
)

type virtioConsole struct {
	*virtioPCI
	name        string
	host, guest *channel.Memory
	txConsumed  int
}

func (p *pc) attachVirtioConsole(name string) error {
	msi, ok := p.cpu.(interface{ SetMSI(uint64, uint32) error })
	if !ok {
		return fmt.Errorf("virtio console requires accelerator MSI support")
	}
	unit := len(p.virtioConsoles)
	if unit >= pcVirtioConsoleCount {
		return fmt.Errorf("no free virtio console slots")
	}
	host, guest, err := channel.NewMemoryPair(consoleCapacity)
	if err != nil {
		return err
	}
	c := &virtioConsole{name: name, host: host, guest: guest}
	c.virtioPCI = newVirtioPCI(virtioPCIOptions{
		BAR:      uint32(pcVirtioGPUMemory + (unit+1)*pcVirtioBARSize),
		VendorID: 0x1af4, DeviceID: 0x1043, SubsystemVendorID: 0x1af4, SubsystemID: 3,
		Class: 7, Subclass: 0x80, Revision: 1, QueueCount: 2, QueueRequest: c.request,
		Reset: func() { c.txConsumed = 0 },
	}, func(address, size uint64, _ bool) ([]byte, error) {
		return p.inputMemory(address, size)
	}, msi.SetMSI)
	if unit%8 != 0 {
		p.virtioConsoles[unit&^7].config[0xe] = 0x80 // PCI multifunction header
	}
	p.virtioConsoles = append(p.virtioConsoles, c)
	return nil
}

func (c *virtioConsole) request(queue uint16, parts []virtioBuffer) (uint32, bool, error) {
	for _, part := range parts {
		if part.write != (queue == 0) {
			return 0, false, fmt.Errorf("virtio console queue %d descriptor has wrong direction", queue)
		}
	}
	if queue == 0 {
		if !c.guest.HasInput() {
			return 0, false, nil
		}
		var total uint32
		for _, part := range parts {
			n, err := c.guest.Read(part.data)
			total += uint32(n)
			if errors.Is(err, channel.ErrWouldBlock) || n < len(part.data) && err == nil {
				break
			}
			if err != nil {
				return 0, false, err
			}
		}
		return total, true, nil
	}
	// A chain can exceed the bounded channel. Keep only the consumed byte
	// count when the host must drain output; the transport revalidates DMA.
	skip := c.txConsumed
	for _, part := range parts {
		if skip >= len(part.data) {
			skip -= len(part.data)
			continue
		}
		data := part.data[skip:]
		skip = 0
		capacity, _, err := c.guest.WriteCapacity()
		if err != nil {
			return 0, false, err
		}
		n, err := c.guest.Write(data[:min(capacity, len(data))])
		if err != nil {
			return 0, false, err
		}
		c.txConsumed += n
		if n < len(data) {
			return 0, false, nil
		}
	}
	c.txConsumed = 0
	return 0, true, nil
}

func (c *virtioConsole) transfer(data []byte, write bool) (int, error) {
	var n int
	var err error
	if write {
		capacity, _, err := c.host.WriteCapacity()
		if err != nil {
			return 0, err
		}
		n, err = c.host.Write(data[:min(capacity, len(data))])
		if err != nil {
			return n, err
		}
	} else {
		n, err = c.host.Read(data)
		if err != nil && !errors.Is(err, channel.ErrWouldBlock) {
			return n, err
		}
	}
	return n, c.poll()
}
