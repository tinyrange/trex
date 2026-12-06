package power

import (
	"fmt"
	"maps"
	"slices"

	"github.com/tinyrange/trex/vmm/ethernet"
)

const (
	bcm5605SChannelControl  = 0x50
	bcm5605Config           = 0x10c
	bcm5605LinkStatus       = 0x140
	bcm5605MIIMParameter    = 0x158
	bcm5605MIIMResult       = 0x15c
	bcm5605ScanPorts        = 0x160
	bcm5605MIIMRead         = 0x90
	bcm5605MIIMWrite        = 0x91
	bcm5605MIIMDone         = 1 << 18
	bcm5605SChannelStart    = 0x80
	bcm5605SChannelDone     = 1 << 1
	bcm5605PacketBufferOK   = 1 << 15
	bcm5605ScanEnabled      = 1 << 19
	bcm5605LinkChanged      = 1 << 8
	bcm5605LinkIRQ          = 1 << 4
	bcm5605SChannelBuffer   = 0x800
	bcm5605Aperture         = 0x10000
	bcm5605PacketRAMBase    = 0x12000000
	bcm5605PacketRAMEntries = (32 << 20) / 16 // the GBP aperture addresses 16-byte entries
)

type bcm5605SChannelTarget struct {
	address uint32
	block   uint8
}

type bcm5605TableEntry [32]uint32

type bcm5605AddressEntry [3]uint32

func (e bcm5605AddressEntry) key() uint64 {
	return uint64(e[1]&0x0fffffff)<<32 | uint64(e[0])
}

type cisco2600EtherSwitch struct {
	command         uint16
	cacheLatency    uint16
	bar             uint32
	registers       [0x200 / 4]uint32
	dma             [4]bcm5605DMAChannel
	phy             [32][32]uint16
	ports           [16]ethernet.Endpoint // indexed by ASIC port number
	message         [34]uint32
	internalRegs    map[bcm5605SChannelTarget]bcm5605TableEntry
	tables          map[bcm5605SChannelTarget]bcm5605TableEntry
	addresses       map[uint64]bcm5605AddressEntry
	vlans           map[uint16]bcm5605TableEntry
	learned         map[uint64]uint8
	packetPoolReady bool
}

func newCisco2600EtherSwitch() *cisco2600EtherSwitch {
	d := &cisco2600EtherSwitch{
		internalRegs: make(map[bcm5605SChannelTarget]bcm5605TableEntry),
		tables:       make(map[bcm5605SChannelTarget]bcm5605TableEntry),
		addresses:    make(map[uint64]bcm5605AddressEntry),
		vlans:        make(map[uint16]bcm5605TableEntry),
		learned:      make(map[uint64]uint8),
	}
	for i := range d.phy {
		d.resetPHY(i)
	}
	return d
}

func (d *cisco2600EtherSwitch) clone() *cisco2600EtherSwitch {
	if d == nil {
		return nil
	}
	copy := *d
	copy.internalRegs = maps.Clone(d.internalRegs)
	copy.tables = maps.Clone(d.tables)
	copy.addresses = maps.Clone(d.addresses)
	copy.vlans = maps.Clone(d.vlans)
	copy.learned = maps.Clone(d.learned)
	for i := range d.dma {
		copy.dma[i].frame = slices.Clone(d.dma[i].frame)
	}
	return &copy
}

func (d *cisco2600EtherSwitch) resetPHY(address int) {
	d.phy[address] = [32]uint16{
		0: 0x3000, // 100BASE-TX and autonegotiation enabled
		1: 0x7809, // 10/100 half and full duplex, autonegotiation capable
		4: 0x01e1, // advertise those same four modes
		6: 0x0004, // next page capable
		7: 0x2001, // initial next-page message
	}
	if address < len(d.ports) {
		// BCM5228 data sheet, MII registers 2 and 3 (revision zero).
		d.phy[address][2], d.phy[address][3] = 0x0040, 0x61d0
	}
}

// The NM-16ESW wiring follows the board port table in IOS 12.4. IOS's
// controller diagnostics expose the ASIC port behind each front-panel port.
var cisco2600EtherSwitchPortOrder = [...]uint8{2, 0, 6, 4, 10, 8, 14, 12, 3, 1, 7, 5, 11, 9, 15, 13}

func (d *cisco2600EtherSwitch) connect(ports []ethernet.Endpoint) error {
	if len(ports) > len(d.ports) {
		return fmt.Errorf("power: too many EtherSwitch endpoints")
	}
	for i, port := range ports {
		if port != nil && d.ports[cisco2600EtherSwitchPortOrder[i]] != nil {
			return fmt.Errorf("power: EtherSwitch port %d already connected", i)
		}
	}
	for i, port := range ports {
		if port != nil {
			d.ports[cisco2600EtherSwitchPortOrder[i]] = port
		}
	}
	return nil
}

func (d *cisco2600EtherSwitch) readPHY(phy, reg int) uint16 {
	value := d.phy[phy][reg]
	auto := d.phy[phy][0]&0x1000 != 0
	if reg == 0x19 {
		return d.phyAuxStatus(phy, auto)
	}
	if !d.link(phy) {
		return value
	}
	switch reg {
	case 1:
		value |= 4
		if auto {
			value |= 0x20
		}
	case 5:
		if auto {
			value = 0x41e1
		}
	case 6:
		if auto {
			value |= 1
		}
	}
	return value
}

func (d *cisco2600EtherSwitch) phyAuxStatus(phy int, auto bool) uint16 {
	control := d.phy[phy][0]
	var status uint16
	if auto {
		status = 2
	}
	if !d.link(phy) {
		return status
	}
	status |= 4
	if !auto {
		return status | (control>>10)&8 | (control>>8)&1
	}
	status |= 0xf010 // negotiation complete, remote supports negotiation
	advertisement := d.phy[phy][4]
	switch {
	case advertisement&0x0100 != 0:
		return status | 5<<8 | 9
	case advertisement&0x0080 != 0:
		return status | 3<<8 | 8
	case advertisement&0x0040 != 0:
		return status | 2<<8 | 1
	case advertisement&0x0020 != 0:
		return status | 1<<8
	}
	return status
}

func (d *cisco2600EtherSwitch) link(phy int) bool {
	return phy < len(d.ports) && d.ports[phy] != nil && d.phy[phy][0]&0x0c00 == 0
}

func (d *cisco2600EtherSwitch) scanLinks() {
	control := &d.registers[bcm5605SChannelControl/4]
	if *control&bcm5605ScanEnabled == 0 {
		return
	}
	status := &d.registers[bcm5605LinkStatus/4]
	mask := d.registers[bcm5605ScanPorts/4]
	next := *status &^ mask
	for phy := range d.ports {
		if d.link(phy) {
			next |= mask & (1 << phy)
		}
	}
	if *status != next {
		*status = next
		*control |= bcm5605LinkChanged
		d.registers[bcm5605IRQStatus/4] |= bcm5605LinkIRQ
	}
}

func (d *cisco2600EtherSwitch) configuration(register uint64, write bool, value uint32) uint64 {
	switch register {
	case 0x00:
		return 0x560514e4
	case 0x04:
		if write {
			d.command = uint16(value) & 0x0147
		}
		return uint64(d.command)
	case 0x08:
		return 0x02000000
	case 0x0c:
		if write {
			d.cacheLatency = uint16(value)
		}
		return uint64(d.cacheLatency)
	case 0x10:
		if write {
			d.bar = value &^ (bcm5605Aperture - 1)
		}
		return uint64(d.bar)
	case 0x3c:
		return 0x100
	}
	return 0
}

func (d *cisco2600EtherSwitch) access(c *CPU, address uint64, n int, write bool, value uint64) (uint64, bool) {
	if d.command&2 == 0 || d.bar == 0 || n != 4 || address&3 != 0 || address < uint64(d.bar) ||
		address-uint64(d.bar) >= bcm5605Aperture {
		return 0, false
	}
	offset := uint32(address) - d.bar
	if offset >= bcm5605SChannelBuffer && offset-bcm5605SChannelBuffer < uint32(len(d.message))*4 {
		word := &d.message[(offset-bcm5605SChannelBuffer)/4]
		if write {
			*word = uint32(value)
		}
		return uint64(*word), true
	}
	if offset >= uint32(len(d.registers))*4 {
		return 0, true
	}
	if !write {
		if offset == bcm5605DMAStatus {
			return uint64(d.readDMAStatus()), true
		}
		if offset == bcm5605SChannelControl {
			// The global packet buffer is available while the model is idle.
			return uint64(d.registers[offset/4] | bcm5605PacketBufferOK), true
		}
		return uint64(d.registers[offset/4]), true
	}
	if offset == bcm5605SChannelControl {
		d.writeControl(c, uint32(value))
	} else if offset == bcm5605DMAStatus {
		d.writeDMAStatus(uint32(value))
	} else if offset == bcm5605IRQStatus {
		d.registers[offset/4] &^= uint32(value)
	} else if offset != bcm5605MIIMResult {
		d.registers[offset/4] = uint32(value)
		if offset == bcm5605Config && value&0x80 != 0 {
			d.registers[bcm5605SChannelControl/4] &^= bcm5605SChannelDone
		}
	}
	return 0, true
}

func (d *cisco2600EtherSwitch) writeControl(c *CPU, value uint32) {
	status := &d.registers[bcm5605SChannelControl/4]
	if value > 0xff {
		return
	}
	mask := uint32(1) << (value & 31)
	if value&0x80 == 0 {
		*status &^= mask
		if mask == bcm5605LinkChanged {
			d.registers[bcm5605IRQStatus/4] &^= bcm5605LinkIRQ
		}
		return
	}
	switch value {
	case bcm5605SChannelStart:
		*status &^= bcm5605SChannelDone
		if d.runSChannel(c) {
			*status |= bcm5605SChannelDone
		}
	case bcm5605MIIMRead, bcm5605MIIMWrite:
		param := d.registers[bcm5605MIIMParameter/4]
		phy, reg := int(param>>16&31), int(param>>24&31)
		if value == bcm5605MIIMRead {
			d.registers[bcm5605MIIMResult/4] = uint32(d.readPHY(phy, reg))
		} else if reg == 0 && param&0x8000 != 0 {
			d.resetPHY(phy)
		} else if reg == 0 {
			d.phy[phy][0] = uint16(param) & 0x7d80
		} else if reg != 1 && reg != 2 && reg != 3 && reg != 5 && reg != 6 && reg != 0x19 {
			d.phy[phy][reg] = uint16(param)
		}
		*status |= bcm5605MIIMDone
	default:
		*status |= mask
	}
}

func (d *cisco2600EtherSwitch) runSChannel(c *CPU) bool {
	header := d.message[0]
	opcode := header >> 26
	target := bcm5605SChannelTarget{address: d.message[1], block: uint8(header >> 14 & 63)}
	var entries map[bcm5605SChannelTarget]bcm5605TableEntry
	switch opcode {
	case 7, 9: // Read or write an entry in ASIC memory.
		entries = d.tables
		if target.block == 5 && target.address&0xff800000 == bcm5605PacketRAMBase {
			// The NM-16ESW has 32 MiB of external shared packet memory.
			// Higher physical row bits alias when IOS probes the installed size.
			target.address = bcm5605PacketRAMBase | target.address&(bcm5605PacketRAMEntries-1)
		}
	case 11, 13: // Read or write a register within a functional block.
		entries = d.internalRegs
	case 15, 17: // Insert or delete a MAC and VLAN address-resolution entry.
		entry := bcm5605AddressEntry(d.message[1:4])
		if opcode == 15 {
			d.addresses[entry.key()] = entry
		} else {
			delete(d.addresses, entry.key())
		}
		d.message[0] = (opcode+1)<<26 | (header & 0x03ffff80)
		return true
	case 22: // Initialize the external packet free-address pool.
		// Frames are processed synchronously. All packet addresses are free
		// when this command completes, including after reinitialization.
		d.packetPoolReady = true
		return true
	default:
		if c.m.eventRoom() {
			c.m.Event("bcm5605-schannel-unsupported", c, fmt.Sprintf("opcode=%d block=%d address=%08x",
				opcode, target.block, target.address))
		}
		return false
	}
	if opcode == 7 || opcode == 11 {
		entry := entries[target]
		copy(d.message[1:], entry[:])
		d.message[0] = (opcode+1)<<26 | (header & 0x03ffff80)
		return true
	}
	length := header >> 7 & 127
	words := int((length + 3) / 4)
	entry := entries[target]
	old := entry
	copy(entry[:words], d.message[2:2+words])
	if entry == (bcm5605TableEntry{}) {
		delete(entries, target)
	} else {
		entries[target] = entry
	}
	if opcode == 9 && target.block == 5 && target.address&0xfffff000 == bcm5605VLANTable {
		d.updateVLAN(old, entry)
	}
	return true
}
