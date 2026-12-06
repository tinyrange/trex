package power

import (
	"encoding/binary"
	"math/bits"
)

// The mainboard EEPROM uses a 93C46 in x16 mode. IOS samples its serial
// output after the rising clock edge. The selected device emits a dummy zero
// at the end of the nine-bit READ command and can stream successive words.
type cisco2600EEPROM struct {
	mac      [6]byte
	words    [64]uint16
	command  uint16
	length   uint8
	address  uint8
	bitsLeft uint8
	reading  bool
	output   bool
	lsbFirst bool
}

const (
	ciscoEEPROMClock  = 0x04
	ciscoEEPROMSelect = 0x10
	ciscoEEPROMInput  = 0x40
	ciscoEEPROMOutput = 0x80
)

func (e *cisco2600EEPROM) pins(old, value byte) {
	if value&ciscoEEPROMSelect == 0 {
		e.command, e.length = 0, 0
		e.reading, e.output = false, false
		return
	}
	if value&ciscoEEPROMClock == 0 || old&ciscoEEPROMClock != 0 {
		return
	}
	if e.reading {
		e.bitsLeft--
		word := e.words[e.address]
		if e.lsbFirst {
			word = bits.Reverse16(word)
		}
		e.output = word&(1<<e.bitsLeft) != 0
		if e.bitsLeft == 0 {
			e.address = (e.address + 1) & 63
			e.bitsLeft = 16
		}
		return
	}
	if e.length == 9 || e.length == 0 && value&ciscoEEPROMInput == 0 {
		return
	}
	e.command <<= 1
	if value&ciscoEEPROMInput != 0 {
		e.command |= 1
	}
	e.length++
	if e.length == 9 && e.command>>6 == 6 {
		e.address, e.bitsLeft, e.reading = uint8(e.command&63), 16, true
		if e.lsbFirst {
			e.address = bits.Reverse8(e.address) >> 2
		}
	}
}

var cisco2600LabMAC = [6]byte{0x02, 0x54, 0x52, 0x26, 0, 0}

func newCisco2600EEPROM(product uint16, mac [6]byte) cisco2600EEPROM {
	// The version-four format records the product identifier and hardware
	// revision as 16-bit fields. The serial number and MAC are lab values.
	cookie := []byte{4, 0xff, 0x40, byte(product >> 8), byte(product), 0x41, 0x03, 0x01, 0xc1, 11}
	cookie = append(cookie, "TREX2600LAB"...)
	cookie = append(cookie, 0xc3, 6)
	cookie = append(cookie, mac[:]...)
	cookie = append(cookie, 0x43, 0, 2)
	for len(cookie) < 128 {
		cookie = append(cookie, 0xff)
	}
	e := cisco2600EEPROM{mac: mac}
	for i := range e.words {
		e.words[i] = binary.BigEndian.Uint16(cookie[2*i:])
	}
	return e
}

// monitorCookie builds the normalized hardware record consumed by IOS at
// handoff. Its field offsets come from the IOS readers of EMT 0x2c.
func (e *cisco2600EEPROM) monitorCookie() [48]byte {
	var cookie [48]byte
	copy(cookie[2:8], e.mac[:])
	product := e.words[1]<<8 | e.words[2]>>8
	binary.BigEndian.PutUint16(cookie[12:], product)
	binary.BigEndian.PutUint16(cookie[33:], 0x0301)
	cookie[44] = 0x50 // board revision A0
	cookie[45] = 4    // byte-wide WIC registers
	return cookie
}
