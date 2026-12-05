package power

import (
	"encoding/binary"

	"github.com/tinyrange/trex/emulator/pcnet"
	"github.com/tinyrange/trex/vmm/ethernet"
)

// prepNetSlot is the IDSEL of the first 40P PCI slot, which the residual
// data routes to IRQ15.
const prepNetSlot = 13

// prepNet is an IBM PCI Ethernet Adapter (AMD PCnet-PCI) in a PCI slot.
// Its one base address register decodes 32 bytes of PCI I/O space.
type prepNet struct {
	config [256]byte
	chip   *pcnet.Controller
	polls  uint32
}

func newPRePNet(m *Machine, mac [6]byte, port ethernet.Endpoint) *prepNet {
	n := &prepNet{}
	binary.LittleEndian.PutUint32(n.config[0:], 0x20001022)
	n.config[8] = 0x02                                // revision
	n.config[9], n.config[10], n.config[11] = 0, 0, 2 // Ethernet controller
	binary.LittleEndian.PutUint32(n.config[16:], 1)   // I/O BAR, unassigned
	n.config[60], n.config[61] = 15, 1                // IRQ15, INTA
	n.config[62], n.config[63] = 6, 0xff              // MIN_GNT, MAX_LAT
	n.chip = pcnet.New(mac, func(address uint32, data []byte, write bool) error {
		return m.prepBusMaster(address, data, write)
	}, port)
	return n
}

func (n *prepNet) configAccess(offset, size int, write bool, value uint64) uint64 {
	for i := 0; i < size && write; i++ {
		reg := offset + i
		b := byte(value >> uint(8*(size-1-i)))
		switch {
		case reg == 4:
			n.config[reg] = b & 7 // I/O, memory and bus-master enables
		case reg == 16:
			n.config[reg] = b&^31 | 1
		case reg > 16 && reg < 20:
			n.config[reg] = b
		case reg == 0xc || reg == 0xd || reg == 0x3c:
			n.config[reg] = b
		}
	}
	return loadBE(n.config[offset:], size)
}

// io decodes CPU accesses to PCI I/O space at 0x80000000. The bus is
// little-endian; the CPU sees bytes in address order.
func (n *prepNet) io(address uint64, size int, write bool, value uint64) (uint64, bool) {
	if n.config[4]&1 == 0 {
		return 0, false
	}
	base := uint64(binary.LittleEndian.Uint32(n.config[16:]) &^ 31)
	offset := address - 0x80000000 - base
	if address < 0x80000000+base || offset >= 32 || offset+uint64(size) > 32 {
		return 0, false
	}
	if write {
		var le uint32
		for i := 0; i < size; i++ {
			le |= uint32(byte(value>>uint(8*(size-1-i)))) << (8 * i)
		}
		n.chip.Write(uint32(offset), size, le)
		return value, true
	}
	le := n.chip.Read(uint32(offset), size)
	var v uint64
	for i := 0; i < size; i++ {
		v = v<<8 | uint64(byte(le>>(8*i)))
	}
	return v, true
}

// prepBusMaster carries a PCI master cycle through the inbound window,
// which maps PCI addresses from 0x80000000 onto RAM.
func (m *Machine) prepBusMaster(address uint32, data []byte, write bool) error {
	if m.prep.net == nil || m.prep.net.config[4]&4 == 0 || address&0x80000000 == 0 {
		return errPRePBus
	}
	start := uint64(address & 0x7fffffff)
	end := start + uint64(len(data))
	if end > uint64(len(m.Mem)) {
		return errPRePBus
	}
	if write {
		copy(m.Mem[start:end], data)
		if len(data) != 0 {
			m.stored(nil, start, len(data))
		}
	} else {
		copy(data, m.Mem[start:end])
	}
	return nil
}

type prepBusError struct{}

func (prepBusError) Error() string { return "PReP: PCI master abort" }

var errPRePBus error = prepBusError{}

// pollNet services the adapter as its own timers would.
func (n *prepBoard) pollNet(m *Machine) {
	if n.net == nil {
		return
	}
	n.net.polls++
	if n.net.polls%8 != 0 {
		return
	}
	_ = n.net.chip.Poll()
	n.updateIRQ(m)
}
