package power

import (
	"fmt"

	"github.com/tinyrange/trex/emulator/pcnet"
	"github.com/tinyrange/trex/vmm/ethernet"
)

const cisco2600PCIIRQ = 3

type cisco2600LAN struct {
	chip         *pcnet.Controller
	port         ethernet.Endpoint
	command      uint16
	mmio, ioBAR  uint32
	cacheLatency uint16
}

func (n *cisco2600LAN) configuration(register uint64, write bool, value uint32) uint64 {
	switch register {
	case 0:
		return 0x20001022
	case 4:
		if write {
			n.command = uint16(value) & 7
		}
		return uint64(n.command)
	case 8:
		return 0x02000000
	case 0xc:
		if write {
			n.cacheLatency = uint16(value)
		}
		return uint64(n.cacheLatency)
	case 0x10:
		if write {
			n.ioBAR = value &^ 31
		}
		return uint64(n.ioBAR | 1)
	case 0x14:
		if write {
			n.mmio = value &^ 31
		}
		return uint64(n.mmio)
	case 0x3c:
		return 0x100 // INTA
	}
	return 0
}

func (n *cisco2600LAN) access(address uint64, size int, write bool, value uint64) (uint64, bool) {
	if n.chip == nil || n.command&2 == 0 || n.mmio == 0 || (size != 1 && size != 2 && size != 4) ||
		address < uint64(n.mmio) || address-uint64(n.mmio)+uint64(size) > 32 {
		return 0, false
	}
	offset := uint32(address) - n.mmio
	// The Xilinx bridge presents the PCI register value in CPU byte order.
	if write {
		n.chip.Write(offset, size, uint32(value))
		return 0, true
	}
	return uint64(n.chip.Read(offset, size)), true
}

func (m *Machine) installCisco2600LAN(model cisco2600Model, baseMAC [6]byte) {
	controller := pcnet.NewPCI2
	if model.fast {
		controller = pcnet.NewFast
	}
	for i := range model.ports {
		mac := baseMAC
		mac[5] += byte(i)
		m.installCisco2600PCnet(i, mac, controller)
	}
}

func (m *Machine) installCisco2600PCnet(device int, mac [6]byte, controller func([6]byte, pcnet.DMA, pcnet.DMA, ethernet.Endpoint) *pcnet.Controller) {
	m.cisco2600.pci.lan[device].chip = controller(mac,
		func(bus uint32, data []byte, write bool) error {
			return m.cisco2600LANTransfer(device, bus, data, write, false)
		}, func(bus uint32, data []byte, write bool) error {
			return m.cisco2600LANTransfer(device, bus, data, write, true)
		}, nil)
}

// ConnectCisco2600LAN attaches isolated Ethernet endpoints to the board's
// built-in PCnet controllers. A nil endpoint leaves that link alone.
func (m *Machine) ConnectCisco2600LAN(ports [2]ethernet.Endpoint) error {
	if m.cisco2600 == nil || m.cisco2600.eeprom == nil {
		return fmt.Errorf("power: Ethernet ports require a named Cisco 2600 chassis")
	}
	return connectCisco2600LAN(m.cisco2600.pci.lan[:2], ports[:])
}

func connectCisco2600LAN(controllers []cisco2600LAN, ports []ethernet.Endpoint) error {
	if len(ports) > len(controllers) {
		return fmt.Errorf("power: too many Ethernet endpoints")
	}
	for i, port := range ports {
		if port == nil {
			continue
		}
		lan := &controllers[i]
		if lan.chip == nil {
			return fmt.Errorf("power: Cisco 2600 has no Ethernet port %d", i)
		}
		if lan.port != nil {
			return fmt.Errorf("power: Cisco 2600 Ethernet port %d already connected", i)
		}
	}
	for i, port := range ports {
		if port != nil {
			lan := &controllers[i]
			lan.port = port
			lan.chip.Connect(port)
		}
	}
	return nil
}

func (m *Machine) cisco2600LANTransfer(port int, address uint32, data []byte, write, fifoSwap bool) error {
	return m.cisco2600PCITransfer(m.cisco2600.pci.lan[port].command, address, data, write, fifoSwap)
}

func (m *Machine) cisco2600PCITransfer(command uint16, address uint32, data []byte, write, bigEndian bool) error {
	p := &m.cisco2600.pci
	bus := uint64(address)
	first, second := uint64(p.slaveBase[0]), uint64(p.slaveBase[1])
	if command&4 == 0 || second <= first || bus < first || bus >= second+(second-first) {
		return fmt.Errorf("power: Cisco 2600 PCI bus master abort at %#x", address)
	}
	base := first
	if bus >= second {
		base = second
	}
	start := bus - base
	if start+uint64(len(data)) > min(uint64(len(m.Mem)), second-first) {
		return fmt.Errorf("power: Cisco 2600 PCI bus master abort at %#x", address)
	}
	// The bridge's first window addresses the big-endian byte lanes.
	if (base == first) != bigEndian {
		for i := range data {
			at := (start + uint64(i)) ^ 3
			if write {
				m.Mem[at] = data[i]
			} else {
				data[i] = m.Mem[at]
			}
		}
		if write && len(data) != 0 {
			firstWord := start &^ 3
			end := (start + uint64(len(data)) + 3) &^ 3
			m.stored(nil, firstWord, int(end-firstWord))
		}
		return nil
	}
	if write {
		return m.WriteReal(start, data)
	}
	copy(data, m.Mem[start:])
	return nil
}

func (b *cisco2600Board) lanInterrupts() byte {
	var pending byte
	if dev := b.pci.etherSwitch; dev != nil && dev.interrupt() {
		pending = 1
	}
	for i, lan := range b.pci.lan {
		if lan.chip != nil && lan.chip.Interrupt() {
			if i < 2 {
				pending |= 0x10 << i
			} else {
				pending |= 1 << (i - cisco2600FirstModuleDevice)
			}
		}
	}
	return pending
}

func (b *cisco2600Board) updateLANInterrupt(c *CPU) {
	b.siu.setIRQ(c, cisco2600PCIIRQ, b.lanInterrupts() != 0)
}

func (b *cisco2600Board) pollLAN(c *CPU) {
	if b.pci.lan[0].chip == nil {
		return
	}
	for i := range b.pci.lan {
		if chip := b.pci.lan[i].chip; chip != nil {
			_ = chip.Poll()
		}
	}
	if dev := b.pci.etherSwitch; dev != nil {
		dev.poll(c)
	}
	b.updateLANInterrupt(c)
}
