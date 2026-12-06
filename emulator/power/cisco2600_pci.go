package power

// Cisco IOS's PCI hardware command documentation identifies the on-board
// Xilinx host bridge and documents its big- and little-endian DMA apertures.
type cisco2600PCI struct {
	bridgeCommand uint16
	slaveBase     [2]uint32
	lan           [8]cisco2600LAN // board ports 0–1, network module ports 4–7
	etherSwitch   *cisco2600EtherSwitch
}

func (p *cisco2600PCI) access(c *CPU, address uint64, n int, write bool, value uint64) (uint64, bool) {
	if p.etherSwitch != nil {
		if result, ok := p.etherSwitch.access(c, address, n, write, value); ok {
			return result, true
		}
	}
	for i := range p.lan {
		if result, ok := p.lan[i].access(address, n, write, value); ok {
			return result, true
		}
	}
	const base = 0x68000000
	if n != 4 || address < base || address >= base+0x10000 || address&3 != 0 {
		return 0, false
	}
	offset := address - base
	device, function, register := offset>>12, (offset>>8)&15, offset&255
	if function == 0 && device == cisco2600FirstModuleDevice && p.etherSwitch != nil {
		return p.etherSwitch.configuration(register, write, uint32(value)), true
	}
	if function == 0 && device < uint64(len(p.lan)) && p.lan[device].chip != nil {
		return p.lan[device].configuration(register, write, uint32(value)), true
	}
	if device != 15 || function != 0 {
		return 0xffffffff, true
	}
	switch register {
	case 0:
		return 0x401310ee, true
	case 4:
		if write {
			p.bridgeCommand = uint16(value) & 0x01ff
		}
		return 0x04000000 | uint64(p.bridgeCommand), true
	case 8:
		return 0x06000000, true
	case 0x10, 0x14:
		index := (register - 0x10) / 4
		if write {
			p.slaveBase[index] = uint32(value) & 0xfc000000
		}
		return uint64(p.slaveBase[index]), true
	}
	return 0, true
}
