package power

import (
	"encoding/binary"

	"github.com/tinyrange/trex/vmm/ethernet"
)

const (
	bcm5605PortTable  = 0x03000000
	bcm5605VLANTable  = 0x05000000
	bcm5605CPUPort    = 25
	bcm5605LookupPort = 23
	bcm5605VIDMask    = 0x0fff
)

func (d *cisco2600EtherSwitch) updateVLAN(old, entry bcm5605TableEntry) {
	oldVID := uint16(old[0] & bcm5605VIDMask)
	vid := uint16(entry[0] & bcm5605VIDMask)
	if vid != oldVID {
		delete(d.vlans, oldVID)
	}
	if vid != 0 && vid != bcm5605VIDMask {
		d.vlans[vid] = entry
	}
}

func (d *cisco2600EtherSwitch) pollPorts(c *CPU) {
	if !d.packetPoolReady {
		return
	}
	for i, endpoint := range d.ports {
		if !d.link(i) {
			continue
		}
		for budget := 0; budget < 8; budget++ {
			frame := endpoint.Receive()
			if frame == nil {
				break
			}
			d.ingress(c, i, frame)
		}
	}
}

func (d *cisco2600EtherSwitch) defaultVLAN(port int) uint16 {
	entry := d.tables[bcm5605SChannelTarget{block: 5, address: bcm5605PortTable + uint32(port)}]
	return uint16(entry[0] & bcm5605VIDMask)
}

func bcm5605FrameTag(frame []byte) (uint16, bool) {
	if len(frame) >= 18 && binary.BigEndian.Uint16(frame[12:14]) == 0x8100 {
		return binary.BigEndian.Uint16(frame[14:16]), true
	}
	return 0, false
}

func bcm5605MACKey(frame []byte, vid uint16) uint64 {
	return uint64(vid)<<48 | uint64(binary.BigEndian.Uint16(frame[:2]))<<32 | uint64(binary.BigEndian.Uint32(frame[2:6]))
}

func (d *cisco2600EtherSwitch) ingress(c *CPU, source int, frame []byte) {
	if len(frame) < 14 || len(frame) > ethernet.MaxFrame {
		return
	}
	tag, tagged := bcm5605FrameTag(frame)
	vid := tag & bcm5605VIDMask
	if vid == 0 {
		vid = d.defaultVLAN(source)
	}
	vlan := d.vlans[vid]
	members, untagged := vlan[1], vlan[2]
	sourceBit := uint32(1) << source
	if members&sourceBit == 0 {
		return
	}
	if source != bcm5605CPUPort && frame[6]&1 == 0 {
		key := bcm5605MACKey(frame[6:12], vid)
		if _, known := d.learned[key]; known || len(d.learned) < 8192 {
			d.learned[key] = uint8(source)
		}
	}
	destinations := members &^ sourceBit
	if frame[0]&1 == 0 {
		key := bcm5605MACKey(frame[:6], vid)
		if known, ok := d.learned[key]; ok {
			destinations &= 1 << known
		} else if _, ok := d.addresses[key]; ok {
			destinations &= 1 << bcm5605CPUPort
		}
	}
	tci := tag&^bcm5605VIDMask | vid
	d.sendPorts(frame, destinations, untagged, tci, tagged)
	if destinations&(1<<bcm5605CPUPort) != 0 {
		d.receiveDMA(c, bcm5605EgressFrame(frame, tci, false, tagged), source, !tagged)
	}
}

func (d *cisco2600EtherSwitch) sendPorts(frame []byte, destinations, untagged uint32, tag uint16, tagged bool) {
	for i, endpoint := range d.ports {
		bit := uint32(1) << i
		if destinations&bit != 0 && d.link(i) {
			_ = endpoint.Send(bcm5605EgressFrame(frame, tag, untagged&bit != 0, tagged))
		}
	}
}

func bcm5605EgressFrame(frame []byte, tag uint16, untag, tagged bool) []byte {
	if untag && tagged {
		out := make([]byte, len(frame)-4)
		copy(out, frame[:12])
		copy(out[12:], frame[16:])
		return out
	}
	if !untag && !tagged {
		out := make([]byte, len(frame)+4)
		copy(out, frame[:12])
		binary.BigEndian.PutUint16(out[12:], 0x8100)
		binary.BigEndian.PutUint16(out[14:], tag)
		copy(out[16:], frame[12:])
		return out
	}
	return frame
}
