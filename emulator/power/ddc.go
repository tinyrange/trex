package power

type ddcPhase byte

const (
	ddcIdle ddcPhase = iota
	ddcAddress
	ddcOffset
	ddcAcknowledge
	ddcRead
	ddcReadAcknowledge
)

// displayDDC presents a read-only display EEPROM on the Rage IIc's GPIO
// wires. An address write sets the index; a repeated start reads from it.
type displayDDC struct {
	edid            [128]byte
	present         bool
	clock, hostData bool
	dataLow         bool
	phase, next     ddcPhase
	shift, bits     byte
	index           byte
	ack             bool
}

func (d *displayDDC) pins(clock, data bool) {
	changedWhileHigh := clock && d.clock && data != d.hostData
	rising, falling := !d.clock && clock, d.clock && !clock
	d.clock, d.hostData = clock, data
	if changedWhileHigh {
		d.phase, d.dataLow, d.bits, d.shift = ddcIdle, false, 0, 0
		if !data && d.present {
			d.phase = ddcAddress
		}
		return
	}
	if rising {
		d.risingEdge(data)
	}
	if falling {
		d.fallingEdge()
	}
}

func (d *displayDDC) risingEdge(data bool) {
	switch d.phase {
	case ddcAddress, ddcOffset:
		d.shift <<= 1
		if data {
			d.shift |= 1
		}
		d.bits++
		if d.bits != 8 {
			return
		}
		d.ack = true
		d.next = ddcIdle
		if d.phase == ddcOffset {
			d.index = d.shift & 0x7f
		} else {
			switch d.shift {
			case 0xa0:
				d.next = ddcOffset
			case 0xa1:
				d.next = ddcRead
			default:
				d.ack = false
			}
		}
		d.phase, d.bits, d.shift = ddcAcknowledge, 0, 0
	case ddcAcknowledge, ddcRead:
		d.bits++
	case ddcReadAcknowledge:
		d.ack = !data
		d.bits = 1
	}
}

func (d *displayDDC) fallingEdge() {
	switch d.phase {
	case ddcAcknowledge:
		if d.bits == 0 {
			d.dataLow = d.ack
			return
		}
		d.dataLow, d.phase, d.bits = false, d.next, 0
		if d.phase == ddcRead {
			d.driveReadBit()
		}
	case ddcRead:
		if d.bits == 8 {
			d.dataLow, d.phase, d.bits = false, ddcReadAcknowledge, 0
			return
		}
		d.driveReadBit()
	case ddcReadAcknowledge:
		if d.bits == 0 {
			return
		}
		d.index = (d.index + 1) & 0x7f
		if !d.ack {
			d.phase = ddcIdle
			return
		}
		d.phase, d.bits = ddcRead, 0
		d.driveReadBit()
	}
}

func (d *displayDDC) driveReadBit() {
	d.dataLow = d.edid[d.index]&(0x80>>d.bits) == 0
}
