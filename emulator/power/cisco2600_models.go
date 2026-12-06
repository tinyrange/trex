package power

import (
	"fmt"
	"strings"
)

type cisco2600Model struct {
	product uint16
	ports   int
	fast    bool
}

// Product numbers are the on-board IDs in the IOS Smart Init table.
var cisco2600Models = map[string]cisco2600Model{
	"2610":   {0x0091, 1, false},
	"2611":   {0x0092, 2, false},
	"2620":   {0x0094, 1, true},
	"2621":   {0x00a2, 2, true},
	"2650":   {0x01c1, 1, true},
	"2651":   {0x01c0, 2, true},
	"2610xm": {0x036a, 1, true},
	"2611xm": {0x036b, 2, true},
	"2620xm": {0x036c, 1, true},
	"2621xm": {0x036d, 2, true},
	"2650xm": {0x036e, 1, true},
	"2651xm": {0x036f, 2, true},
}

// SetCisco2600Mainboard installs the selected board before IOS starts. A zero
// address uses the default lab MAC. Dual-port models reserve the next address.
func (m *Machine) SetCisco2600Mainboard(name string, mac [6]byte) error {
	model, ok := cisco2600Models[name]
	if !ok {
		return fmt.Errorf("power: unknown Cisco 2600 model %q", name)
	}
	if m.cisco2600 == nil || m.instructions != 0 || m.cisco2600.eeprom != nil {
		return fmt.Errorf("power: mainboard configuration requires a fresh Cisco 2600")
	}
	if mac == ([6]byte{}) {
		mac = cisco2600LabMAC
	}
	if mac[0]&1 != 0 || model.ports == 2 && mac[5] == 0xff {
		return fmt.Errorf("power: Cisco 2600 requires a unicast base MAC with room for all ports")
	}
	eeprom := newCisco2600EEPROM(model.product, mac)
	m.cisco2600.eeprom = &eeprom
	m.cisco2600.flash = &cisco2600Flash{pages: make(map[uint32][ciscoFlashPage]byte)}
	if strings.HasSuffix(name, "xm") {
		// The XM flash identification pins describe a 16 MiB onboard
		// bank and one populated 16 MiB SIMM bank.
		m.cisco2600.flashGeometry = 0xa0
	}
	m.installCisco2600LAN(model, mac)
	return nil
}
