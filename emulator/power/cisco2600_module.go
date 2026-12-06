package power

import (
	"fmt"

	"github.com/tinyrange/trex/emulator/pcnet"
	"github.com/tinyrange/trex/vmm/ethernet"
)

const (
	cisco2600FirstModuleDevice = 4
	cisco2600ModuleEnable      = 1
	cisco2600ModuleMACOffset   = 0x10
)

// InstallCisco2600EthernetModule populates the expansion slot before boot.
func (m *Machine) InstallCisco2600EthernetModule(name string) error {
	b := m.cisco2600
	if b == nil || b.eeprom == nil || b.module != nil || m.instructions != 0 {
		return fmt.Errorf("power: Ethernet module requires a fresh Cisco 2600 with an empty module slot")
	}
	if name == "nm-16esw" {
		if err := b.installEtherSwitchEEPROM(); err != nil {
			return err
		}
		b.pci.etherSwitch = newCisco2600EtherSwitch()
		return nil
	}
	var product, part byte
	var ports int
	switch name {
	case "nm-1e":
		product, part, ports = 0x43, 0xea, 1
	case "nm-4e":
		product, part, ports = 0x42, 0xeb, 4
	default:
		return fmt.Errorf("power: unknown Cisco 2600 Ethernet module %q", name)
	}
	if int(b.eeprom.mac[5])+cisco2600ModuleMACOffset+ports-1 > 0xff {
		return fmt.Errorf("power: Cisco 2600 base MAC leaves no room for the module ports")
	}
	// Format-one network module identification, using the product and part
	// fields reported by physical cards. The serial number is a lab value.
	data := []byte{1, product, 1, 1, 0, 0, 0, 1, 0x50, 0x07, part, 3, 0, 0, 0, 0, 0x78}
	b.module = newCisco2600ModuleEEPROM(data)
	for i := range ports {
		device := cisco2600FirstModuleDevice + i
		mac := b.eeprom.mac
		mac[5] += cisco2600ModuleMACOffset + byte(i)
		m.installCisco2600PCnet(device, mac, pcnet.NewPCI2)
	}
	return nil
}

// Format-four IDPROM fields observed in Cisco's hardware inventory output.
// Use a locally administered MAC block derived from the selected lab chassis.
func (b *cisco2600Board) installEtherSwitchEEPROM() error {
	const macCount = 17
	mac := b.eeprom.mac
	if int(mac[5])+cisco2600ModuleMACOffset+macCount-1 > 255 {
		return fmt.Errorf("power: Cisco 2600 base MAC leaves no room for the EtherSwitch block")
	}
	mac[5] += cisco2600ModuleMACOffset
	data := []byte{
		4, 0xff, 0x40, 0x02, 0xa9, 0x41, 1, 0, // format, product, hardware revision
		0xc0, 0x46, 3, 0x20, 0, 0x3b, 0x34, 2, // top assembly
		0x42, 'A', '1',
		0xcf, 6, // base MAC
	}
	data = append(data, mac[:]...)
	data = append(data, 0x43, 0, macCount, 0xcb, 0x88)
	data = append(data, "NM-16ESW"...)
	data = append(data, 0x89, 'V', '0', '1', ' ')
	b.module = newCisco2600ModuleEEPROM(data)
	return nil
}

func newCisco2600ModuleEEPROM(data []byte) *cisco2600EEPROM {
	e := &cisco2600EEPROM{lsbFirst: true}
	for i := range e.words {
		e.words[i] = 0xffff
	}
	for i, value := range data {
		if i%2 == 0 {
			e.words[i/2] = uint16(value)<<8 | 0xff
		} else {
			e.words[i/2] = e.words[i/2]&0xff00 | uint16(value)
		}
	}
	return e
}

func (b *cisco2600Board) selectedEEPROM() *cisco2600EEPROM {
	if b.module != nil && b.control&cisco2600ModuleEnable != 0 {
		return b.module
	}
	return b.eeprom
}

// ConnectCisco2600ModuleLAN connects switch endpoints in module port order.
func (m *Machine) ConnectCisco2600ModuleLAN(ports []ethernet.Endpoint) error {
	if m.cisco2600 == nil || m.cisco2600.module == nil {
		return fmt.Errorf("power: no Cisco 2600 Ethernet module installed")
	}
	if sw := m.cisco2600.pci.etherSwitch; sw != nil {
		return sw.connect(ports)
	}
	return connectCisco2600LAN(m.cisco2600.pci.lan[cisco2600FirstModuleDevice:], ports)
}
