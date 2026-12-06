package power

import (
	"encoding/binary"
	"hash/crc32"
)

const (
	bcm5605DMAControl     = 0x100
	bcm5605DMAStatus      = 0x104
	bcm5605DMADescriptors = 0x110
	bcm5605IRQStatus      = 0x144
	bcm5605IRQMask        = 0x148
	bcm5605EndianSelect   = 0x174

	bcm5605DMATransmit = 1
	bcm5605DMAAbort    = 4
	bcm5605DMAChain    = 1 << 31
	bcm5605DMAScatter  = 1 << 18
	bcm5605DMAReload   = 1 << 17
	bcm5605DMAValid    = 1 << 31
	bcm5605DMAEnd      = 1 << 30
	bcm5605DMAUntagged = 1 << 29
	bcm5605DMAStart    = 1 << 20
)

type bcm5605DMAChannel struct {
	address    uint32
	active     bool
	frame      []byte
	ports      uint32
	untag      uint32
	replaceFCS bool
}

func (d *cisco2600EtherSwitch) interrupt() bool {
	return d.registers[bcm5605IRQStatus/4]&d.registers[bcm5605IRQMask/4] != 0
}

func (d *cisco2600EtherSwitch) dmaMode(channel int) uint8 {
	return uint8(d.registers[bcm5605DMAControl/4] >> (channel * 8))
}

func (d *cisco2600EtherSwitch) readDMAStatus() uint32 {
	var status uint32
	for i, channel := range d.dma {
		if channel.active {
			status |= 1 << (18 + i)
		}
	}
	return status
}

func (d *cisco2600EtherSwitch) writeDMAStatus(value uint32) {
	channel := int(value & 3)
	switch value &^ 3 {
	case 0:
		d.dma[channel] = bcm5605DMAChannel{}
	case 4:
		d.registers[bcm5605IRQStatus/4] &^= 0x100 << (channel * 2)
	case 8:
		d.registers[bcm5605IRQStatus/4] &^= 0x80 << (channel * 2)
	case 0x80:
		d.dma[channel] = bcm5605DMAChannel{
			active:  d.dmaMode(channel)&bcm5605DMAAbort == 0,
			address: d.registers[bcm5605DMADescriptors/4+channel],
		}
	}
}

func (d *cisco2600EtherSwitch) poll(c *CPU) {
	d.scanLinks()
	for i := range d.dma {
		channel := &d.dma[i]
		if d.dmaMode(i)&bcm5605DMAAbort != 0 {
			channel.active = false
			channel.frame = nil
		}
		if channel.active && d.dmaMode(i)&bcm5605DMATransmit != 0 {
			d.transmitDMA(c, i)
		}
	}
	d.pollPorts(c)
}

func (d *cisco2600EtherSwitch) transmitDMA(c *CPU, number int) {
	channel := &d.dma[number]
	for budget := 0; channel.active && budget < 32; budget++ {
		var words [32]byte
		endian := d.dmaEndian()
		transfer := c.m.cisco2600PCITransfer
		if err := transfer(d.command, channel.address, words[:], false, endian == binary.BigEndian); err != nil {
			d.dmaFault(c, number, err)
			return
		}
		buffer, control := endian.Uint32(words[:4]), endian.Uint32(words[4:8])
		if control&bcm5605DMAReload != 0 {
			d.advanceDMA(number, control, buffer)
			continue
		}
		count := int(control & 0xffff)
		status := bcm5605DMAValid | uint32(count)
		if len(channel.frame)+count > 16384 {
			status = bcm5605DMAValid
			channel.frame = nil
		} else {
			old := len(channel.frame)
			if old == 0 {
				channel.ports = endian.Uint32(words[8:12])
				channel.untag = endian.Uint32(words[12:16])
				channel.replaceFCS = control>>25&3 == 2
			}
			channel.frame = append(channel.frame, make([]byte, count)...)
			if err := transfer(d.command, buffer, channel.frame[old:], false, true); err != nil {
				d.dmaFault(c, number, err)
				return
			}
			if control&bcm5605DMAScatter == 0 {
				frame := channel.frame
				if channel.replaceFCS && len(frame) >= 4 {
					frame = frame[:len(frame)-4]
				}
				d.transmitFrame(c, frame, channel.ports, channel.untag)
				channel.frame = channel.frame[:0]
			}
		}
		endian.PutUint32(words[20:24], status)
		endian.PutUint32(words[24:28], 1<<8)
		endian.PutUint32(words[28:32], 1<<31)
		if err := transfer(d.command, channel.address+20, words[20:], true, endian == binary.BigEndian); err != nil {
			d.dmaFault(c, number, err)
			return
		}
		d.advanceDMA(number, control, channel.address+uint32(len(words)))
	}
}

func (d *cisco2600EtherSwitch) transmitFrame(c *CPU, frame []byte, ports, untag uint32) {
	if len(frame) < 14 {
		return
	}
	if ports == 0 || ports&(1<<bcm5605LookupPort) != 0 {
		// IOS uses a reserved port in the DMA bitmap to send a frame
		// through the switch lookup engine. Keep its VLAN for lookup.
		d.ingress(c, bcm5605CPUPort, frame)
		ports &^= 1 << bcm5605LookupPort
	}
	if ports == 0 {
		return
	}
	tag, tagged := bcm5605FrameTag(frame)
	if !tagged {
		untag = ports
	}
	d.sendPorts(frame, ports, untag, tag, tagged)
}

func (d *cisco2600EtherSwitch) receiveDMA(c *CPU, frame []byte, source int, untag bool) {
	for number := range d.dma {
		if d.dma[number].active && d.dmaMode(number)&bcm5605DMATransmit == 0 {
			d.receiveOnChannel(c, number, frame, source, untag)
			return
		}
	}
}

func (d *cisco2600EtherSwitch) receiveOnChannel(c *CPU, number int, frame []byte, source int, untag bool) {
	channel := &d.dma[number]
	endian := d.dmaEndian()
	transfer := c.m.cisco2600PCITransfer
	size := max(60, len(frame))
	packet := make([]byte, size+4)
	copy(packet, frame)
	binary.LittleEndian.PutUint32(packet[size:], crc32.ChecksumIEEE(packet[:size]))
	sent := 0
	for budget := 0; channel.active && budget < 32; budget++ {
		var words [32]byte
		if err := transfer(d.command, channel.address, words[:], false, endian == binary.BigEndian); err != nil {
			d.dmaFault(c, number, err)
			return
		}
		buffer, control := endian.Uint32(words[:4]), endian.Uint32(words[4:8])
		if control&bcm5605DMAReload != 0 {
			d.advanceDMA(number, control, buffer)
			continue
		}
		count := min(len(packet)-sent, int(control&0xffff))
		status := bcm5605DMAValid | uint32(count)
		if sent == 0 {
			status |= bcm5605DMAStart
		}
		if untag {
			status |= bcm5605DMAUntagged
		}
		if sent+count == len(packet) {
			status |= bcm5605DMAEnd
		}
		if err := transfer(d.command, buffer, packet[sent:sent+count], true, true); err != nil {
			d.dmaFault(c, number, err)
			return
		}
		endian.PutUint32(words[20:24], status)
		endian.PutUint32(words[24:28], 1<<8|uint32(source))
		endian.PutUint32(words[28:32], 1<<31)
		if err := transfer(d.command, channel.address+20, words[20:], true, endian == binary.BigEndian); err != nil {
			d.dmaFault(c, number, err)
			return
		}
		d.advanceDMA(number, control, channel.address+uint32(len(words)))
		sent += count
		if sent == len(packet) {
			return
		}
	}
}

func (d *cisco2600EtherSwitch) dmaEndian() binary.ByteOrder {
	if d.registers[bcm5605EndianSelect/4] != 0 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

func (d *cisco2600EtherSwitch) advanceDMA(number int, control, next uint32) {
	channel := &d.dma[number]
	d.registers[bcm5605IRQStatus/4] |= 0x80 << (number * 2)
	if control&bcm5605DMAChain == 0 {
		d.registers[bcm5605IRQStatus/4] |= 0x100 << (number * 2)
		channel.active = false
		channel.frame = nil
		return
	}
	channel.address = next
}

func (d *cisco2600EtherSwitch) dmaFault(c *CPU, number int, err error) {
	d.dma[number] = bcm5605DMAChannel{}
	c.m.Event("bcm5605-dma-fault", c, err.Error())
}
