package r3000

import "github.com/tinyrange/trex/emulator/dp83932"

func (m *Machine) sonicBus() dp83932.Bus {
	bus := dp83932.Bus{DMA: m.dma, Cycles: m.cycles}
	if m.net != nil {
		bus.Send = m.net.Send
	}
	return bus
}

func (m *Machine) sonicAccess(offset, size, value uint32, write bool) (uint32, bool) {
	index, lane := offset/4, offset&3
	if index >= 64 || lane != 0 && !(lane == 1 && size == 1) {
		return 0, false
	}
	mask := uint16(0xffff)
	if size == 1 {
		mask = 0xff << (8 * lane)
	}
	if write {
		m.sonic.Write(m.sonicBus(), index, uint16(value<<(8*lane)), mask)
		return 0, true
	}
	return uint32((m.sonic.Read(index, m.cycles) & mask) >> (8 * lane)), true
}
