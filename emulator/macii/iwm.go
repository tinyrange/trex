package macii

// iwm models the Integrated Woz Machine soft switches with both drive
// connectors empty. The ROM can program its mode and detect absent media.
type iwm struct {
	lines byte
	mode  byte
}

const (
	iwmMotor = 1 << 4
	iwmQ6    = 1 << 6
	iwmQ7    = 1 << 7
)

func (d *iwm) selectSwitch(address uint64) {
	line := byte(1 << (address >> 1))
	if address&1 != 0 {
		d.lines |= line
	} else {
		d.lines &^= line
	}
}

func (d *iwm) read(address uint64) byte {
	d.selectSwitch(address)
	switch d.lines & (iwmQ6 | iwmQ7) {
	case iwmQ6:
		// The drive sense line floats high when no drive is connected.
		return 0x80 | d.mode | d.lines&iwmMotor<<1
	case iwmQ7:
		return 0xc0 // the write latch is ready and has not under-run
	default:
		return 0 // no flux data
	}
}

func (d *iwm) write(address uint64, value byte) {
	d.selectSwitch(address)
	if d.lines&(iwmQ6|iwmQ7|iwmMotor) == iwmQ6|iwmQ7 {
		d.mode = value & 0x1f
	}
}
