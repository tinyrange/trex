package power

import "fmt"

const cisco2600WICSelect = 0x78

type cisco2600WIC struct {
	present bool
	eeprom  [32]byte
	phase   uint8
	address uint8
	control [2]byte
	port    [2]byte
}

func (b *cisco2600Board) accessWIC(address uint64, size int, write bool, value uint64) (uint64, bool) {
	offset := address - 0x67000000
	if offset >= 0x800 || size != 1 {
		return 0, false
	}
	wic := &b.wics[offset/0x400]
	if !wic.present {
		return 0, true
	}
	switch offset & 0x3ff {
	case 0x04, 0x14:
		channel := (offset >> 4) & 1
		if write {
			wic.port[channel] = byte(value) & 0x1f
		}
		// The cable ID is shifted through bit 5. A disconnected port
		// reports the four-bit no-cable ID (all zero on this pin).
		return uint64(wic.port[channel]), true
	case 0x08, 0x18:
		channel := (offset >> 4) & 1
		if write {
			wic.control[channel] = byte(value) & 3
		}
		return uint64(wic.control[channel]), true
	}
	return 0, false
}

func (w *cisco2600WIC) spiByte(value byte) byte {
	switch w.phase {
	case 0:
		if value == 0x03 {
			w.phase = 1
		}
	case 1:
		w.address, w.phase = value&31, 2
	case 2:
		result := w.eeprom[w.address]
		w.address = (w.address + 1) & 31
		return result
	}
	return 0xff
}

func (b *cisco2600Board) wicSelect(value byte) {
	for slot := range b.wics {
		mask := byte(3 << (5 - 2*slot))
		if (b.wicControl^value)&mask != 0 {
			b.wics[slot].phase = 0
		}
	}
	b.wicControl = value & cisco2600WICSelect
}

func (b *cisco2600Board) wicSPIByte(value byte) byte {
	for slot := range b.wics {
		mask := byte(3 << (5 - 2*slot))
		if b.wics[slot].present && b.wicControl&mask == mask {
			return b.wics[slot].spiByte(value)
		}
	}
	return 0xff
}

// InstallCisco2600WIC1T installs the serial card's physical presence and
// identification EEPROM before reset. The CPM serial data path is separate.
func (m *Machine) InstallCisco2600WIC1T(slot int) error {
	b := m.cisco2600
	if b == nil || b.eeprom == nil || slot < 0 || slot >= len(b.wics) || m.instructions != 0 ||
		b.rommon.started || b.wics[slot].present {
		return fmt.Errorf("power: WIC-1T requires a fresh named Cisco 2600 with an empty WIC slot (0 or 1)")
	}
	wic := &b.wics[slot]
	wic.present = true
	// Format 1 and hardware product 0x02 identify a single-port serial
	// WIC. The serial and revision fields describe a lab card.
	wic.eeprom = [32]byte{1, 2, 1, 0, 0, 0, 0, byte(1 + slot), 0x50, 0x05, 0xea, 2, 0, 0, 0, 0, 0x50}
	for i := 17; i < len(wic.eeprom); i++ {
		wic.eeprom[i] = 0xff
	}
	return nil
}
