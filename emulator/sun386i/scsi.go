package sun386i

import "github.com/tinyrange/trex/scsi"

// A2 selects the WD33C93A data port. A DMA acknowledge selects the SCSI
// data register directly, with the requester programmed to the device base.
const scsiBase = 0xfb000000
const scsiDMAChannel = 7

func (m *Machine) SCSITarget(id byte) *scsi.Disk {
	if id != 0 {
		return nil
	}
	return &m.target
}
func (m *Machine) SCSIDMAEnabled(toRAM bool) bool {
	b := &m.dma[1]
	return m.scsi.Registers[1]&0xe0 != 0 && b.commandI&4 == 0 && b.mask&8 == 0 && b.waiting&8 == 0
}
func (m *Machine) SCSIDMAWindow() uint32 { return m.dmaChannels[scsiDMAChannel].count + 1 }
func (m *Machine) SCSITransfer(data []byte, toRAM bool) bool {
	d := &m.dmaChannels[scsiDMAChannel]
	bank := &m.dma[1]
	mode := bank.mode[3]
	direction := byte(2)
	if toRAM {
		direction = 1
	}
	n := uint32(len(data))
	if mode>>2&3 != direction || mode&0x20 != 0 || d.requester != scsiBase || n > d.count+1 || uint64(d.target)+uint64(n) > uint64(len(m.ram)) {
		return false
	}
	mem := m.ram[d.target : d.target+n]
	if toRAM {
		copy(mem, data)
	} else {
		copy(data, mem)
	}
	d.target += n
	terminal := n == d.count+1
	d.count = (d.count - n) & 0xffffff
	if terminal {
		bank.terminal |= 8
		if bank.chaining[3]&4 != 0 {
			if bank.chainEmpty&8 == 0 {
				m.reloadDMA(7)
			} else {
				bank.waiting |= 8
			}
		} else if mode&0x10 == 0 {
			bank.mask |= 8
		}
	}
	return true
}
