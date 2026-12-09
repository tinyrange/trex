package macii

import "fmt"

// asc contains the Macintosh II wavetable registers and the Quadra's enhanced
// PCM FIFOs. Both advance without an attached audio consumer.
type asc struct {
	wave                         [2048]byte
	phase, increment             [4]uint32
	mode, channelControl, volume byte
	divider                      uint8
	enhanced                     bool
	fifoMode                     byte
	fifoHead, fifoCount          [2]uint16
	fifoIRQControl               [2]byte
	extended                     [0x40]byte
	irq                          bool
}

func (a *asc) reset(enhanced bool) {
	*a = asc{enhanced: enhanced, fifoIRQControl: [2]byte{1, 1}}
}

func (a *asc) fifoStatus() byte {
	var status byte
	for channel, count := range a.fifoCount {
		if count < 512 {
			status |= 1 << (2 * channel)
		}
		if count == 0 || count == 1024 {
			status |= 2 << (2 * channel)
		}
	}
	return status
}

func (a *asc) checkFIFOIRQ() {
	if a.mode != 1 {
		return
	}
	status := a.fifoStatus()
	for channel, disabled := range a.fifoIRQControl {
		if disabled&1 == 0 && status&(1<<(2*channel)) != 0 {
			a.irq = true
		}
	}
}

func (a *asc) read(offset uint64) byte {
	switch {
	case offset < 0x800:
		return a.wave[offset]
	case offset == 0x800 && a.enhanced:
		return 0xb0
	case offset == 0x801:
		return a.mode
	case offset == 0x802:
		return a.channelControl
	case offset == 0x803:
		return a.fifoMode
	case offset == 0x804 && a.enhanced:
		a.irq = false
		return a.fifoStatus()
	case offset == 0x806:
		return a.volume
	case offset == 0x807 && a.enhanced:
		return 3
	case a.enhanced && (offset == 0xf09 || offset == 0xf29):
		return a.fifoIRQControl[(offset-0xf09)>>5]
	case a.enhanced && offset >= 0xf00 && offset < 0xf40:
		return a.extended[offset-0xf00]
	case offset >= 0x810 && offset < 0x830:
		voice := (offset - 0x810) / 8
		field := offset & 7
		value := a.phase[voice]
		if field >= 4 {
			value = a.increment[voice]
		}
		return byte(value >> (8 * (3 - (field & 3))))
	case offset >= 0x1000:
		return 0xff
	default:
		return 0 // version 0 and inactive FIFO status
	}
}

func (a *asc) write(offset uint64, data byte) error {
	switch {
	case offset < 0x800:
		if a.enhanced && a.mode == 1 {
			channel := offset >> 10
			if a.fifoCount[channel] < 1024 {
				position := (a.fifoHead[channel] + a.fifoCount[channel]) & 1023
				a.wave[channel*1024+uint64(position)] = data
				a.fifoCount[channel]++
			}
		} else {
			a.wave[offset] = data
		}
	case offset == 0x801:
		mode := data & 3
		if a.enhanced {
			mode &= 1
			if mode != a.mode {
				a.fifoHead, a.fifoCount, a.irq = [2]uint16{}, [2]uint16{}, false
			}
			a.mode = mode
			return nil
		}
		if mode != 0 && mode != 2 {
			return fmt.Errorf("macii: unsupported ASC mode %d", mode)
		}
		a.mode = mode
	case offset == 0x802:
		if !a.enhanced {
			a.channelControl = data
		}
	case offset == 0x803:
		a.fifoMode = data
		if data&0x80 != 0 {
			a.fifoHead, a.fifoCount, a.irq = [2]uint16{}, [2]uint16{}, false
		}
	case offset == 0x806:
		a.volume = data & 0xe0
	case a.enhanced && (offset == 0xf09 || offset == 0xf29):
		a.fifoIRQControl[(offset-0xf09)>>5] = data & 1
		a.irq = false
		a.checkFIFOIRQ()
	case a.enhanced && offset >= 0xf00 && offset < 0xf40:
		a.extended[offset-0xf00] = data
	case offset >= 0x810 && offset < 0x830:
		voice := (offset - 0x810) / 8
		field := offset & 7
		if field&3 != 0 {
			value := &a.phase[voice]
			if field >= 4 {
				value = &a.increment[voice]
			}
			shift := 8 * (3 - (field & 3))
			*value = *value&^(0xff<<shift) | uint32(data)<<shift
		}
	}
	return nil
}

func (a *asc) tick() {
	if a.enhanced && a.mode == 1 {
		a.divider++
		// EASC's 44.1 kHz rate on the board's instruction clock.
		if a.divider < 71 {
			return
		}
		a.divider = 0
		for channel, count := range a.fifoCount {
			if count != 0 {
				a.fifoHead[channel] = (a.fifoHead[channel] + 1) & 1023
				a.fifoCount[channel]--
			}
		}
		a.checkFIFOIRQ()
		return
	}
	if a.mode != 2 {
		return
	}
	a.divider++
	if a.divider < 140 {
		return
	}
	a.divider = 0
	for i := range a.phase {
		a.phase[i] = (a.phase[i] + a.increment[i]) & 0xffffff
	}
}
