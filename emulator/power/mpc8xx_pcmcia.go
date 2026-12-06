package power

// An unpopulated PC Card socket deasserts both active-low card-detect pins.
// MPC860 User's Manual, PCMCIA Interface Input Pins Register (PIPR).
func (c *CPU) mpc8xxPCMCIA(address uint64, size int) (uint64, bool) {
	base := c.SPR[638]&0xffff0000 | 0xf0
	const cardAbsent = 0x18
	pins := [4]byte{cardAbsent, 0, cardAbsent, 0}
	if board := c.m.cisco2600; board != nil && board.eeprom != nil {
		// IOS samples the chassis's active-low overtemperature input here.
		pins[0] |= 0x20
		if board.module == nil {
			// Cisco also routes network-module presence to PIPR.
			pins[0] |= 0x40
		}
	}
	if address < base || size > 4 || address-base+uint64(size) > uint64(len(pins)) {
		return 0, false
	}
	return loadBE(pins[address-base:], size), true
}
