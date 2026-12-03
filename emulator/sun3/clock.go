package sun3

func (b *Bus) InstructionBoundary() uint8 {
	b.clock.Advance()
	if b.interrupt&1 == 0 {
		return 0
	}
	timer := b.clock.Interrupt()
	switch {
	case timer && b.interrupt&0x80 != 0:
		return 7
	case b.serial[0].Interrupt() || b.serial[1].Interrupt():
		return 6
	case timer && b.interrupt&0x20 != 0:
		return 5
	case b.interrupt&8 != 0:
		return 3
	case b.interrupt&4 != 0 || b.adapter.Interrupt():
		return 2
	case b.interrupt&2 != 0:
		return 1
	}
	return 0
}

// The VME disk controller supplies its programmed vector on interrupt
// acknowledge; the onboard sources use the processor's autovectors.
func (b *Bus) InterruptVector(level uint8) uint16 {
	if level == 6 {
		for i := range b.serial {
			if v, ok := b.serial[i].InterruptVector(); ok {
				return uint16(v)
			}
		}
	}
	if level == 2 && b.adapter.Interrupt() {
		return uint16(b.adapter.Vector())
	}
	return 24 + uint16(level)
}
