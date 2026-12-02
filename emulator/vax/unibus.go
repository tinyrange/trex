package vax

import (
	"hash/crc32"
	"slices"

	"github.com/tinyrange/trex/vmm/ethernet"
)

const (
	ubaBase    = nexusBase + 3*8192
	unibusBase = 0x20100000
	deunaBase  = unibusBase + 0774510
)

type unibus struct {
	sent, received           uint64
	lastFunction             byte
	ram                      []byte
	endpoint                 ethernet.Endpoint
	mac, factory             [6]byte
	multicast                [][6]byte
	maps                     [496]uint32
	control, status, failing uint32
	vector                   [4]uint32
	csr                      [4]uint16
	pcb                      uint32
	mode                     uint16
	irq                      bool
	tx, rx                   ring
	frame                    []byte
}
type ring struct{ base, stride, length, index uint32 }

func (r *ring) descriptor() uint32 { return r.base + r.index*r.stride }
func (r *ring) next()              { r.index = (r.index + 1) % r.length }
func (u *unibus) reg(a uint32, write bool, v uint32) uint32 {
	i := (a - ubaBase) / 4
	if i >= 512 && i < 512+496 {
		if write {
			u.maps[i-512] = v
		}
		return u.maps[i-512]
	}
	switch i {
	case 0:
		return 0x10028
	case 1:
		if write {
			if v&1 != 0 {
				clear(u.maps[:])
				u.reset()
			}
			u.control = v & 0x7c
		}
		return u.control
	case 2:
		if write {
			u.status &^= v
		}
		return u.status
	case 3:
		return 0x8010028
	case 4, 6:
		return 0
	case 5, 7:
		return u.failing
	case 8, 9, 10, 11:
		if write {
			u.vector[i-8] = v
		}
		return u.vector[i-8]
	case 12, 13, 14, 15:
		if i == 13 && u.irq {
			u.irq = false
			return 0120
		}
		return 0
	}
	if i >= 16 && i < 32 {
		return 0
	}
	panic(busTimeout(a))
}
func (u *unibus) reset() {
	u.csr = [4]uint16{0x880, 2}
	u.irq = false
	u.mode = 0
	u.mac = u.factory
	u.multicast = nil
	u.tx, u.rx = ring{}, ring{}
	u.frame = nil
}
func (u *unibus) signal(bits uint16) {
	u.csr[0] |= bits
	if u.csr[0]&0xff00 != 0 {
		u.csr[0] |= 0x80
		u.irq = u.csr[0]&64 != 0
	} else {
		u.csr[0] &^= 0x80
		u.irq = false
	}
}
func (u *unibus) io(a uint32, w int, write bool, v uint32) uint32 {
	if a < deunaBase || a+uint32(w) > deunaBase+8 {
		u.failing = (a - unibusBase) >> 2
		u.status |= 1
		return 0
	}
	if w == 4 {
		return u.io(a, 2, write, v) | u.io(a+2, 2, write, v>>16)<<16
	}
	reg := (a - deunaBase) / 2
	if !write {
		return uint32(u.csr[reg]) >> ((a & 1) * 8) & mask(w)
	}
	x := uint16(v)
	if w == 1 && a&1 != 0 {
		if reg == 0 {
			u.csr[0] &^= x << 8
			u.signal(0)
			return 0
		}
		x = x<<8 | u.csr[reg]&255
	}

	switch reg {
	case 0:
		if w == 2 {
			u.csr[0] &^= x & 0xff00
		}
		if x&32 != 0 {
			u.reset()
			break
		}
		if (u.csr[0]^x)&64 != 0 {
			u.csr[0] ^= 64
			u.signal(0x800)
			break
		}
		u.csr[0] = u.csr[0]&^15 | x&15
		switch x & 15 {
		case 0:
			u.signal(0)
		case 1:
			u.pcb = uint32(u.csr[2]) | uint32(u.csr[3])<<16
			u.signal(0x800)
		case 2:
			if u.command() {
				u.signal(0x800)
			} else {
				u.signal(0x4800)
			}
		case 3:
			u.reset()
			u.signal(0x800)
		case 4:
			u.csr[1] = 3
			u.signal(0x800)
		case 8:
			u.transmit()
			u.signal(0x800)
		case 14, 15:
			u.csr[1] = 2
			u.signal(0x800)
		default:
			u.signal(0x4000)
		}
	case 2:
		u.csr[2] = x &^ 1
	case 3:
		u.csr[3] = x & 3
	}
	return 0
}

// dma translates every UNIBUS page and rejects invalid mappings before accessing it.
func (u *unibus) dma(a uint32, b []byte, write bool) bool {
	for len(b) > 0 {
		idx := a >> 9
		if idx >= 496 {
			return false
		}
		p := u.maps[idx]
		if p>>31 == 0 {
			return false
		}
		pa := (p&0x1fffff)<<9 | a&511
		if p&0x01e00000 != 0 && p&0x02000000 != 0 {
			pa++
		}
		n := min(len(b), int(512-a%512))
		if uint64(pa)+uint64(n) > uint64(len(u.ram)) {
			return false
		}
		if write {
			copy(u.ram[pa:], b[:n])
		} else {
			copy(b[:n], u.ram[pa:])
		}
		b = b[n:]
		a += uint32(n)
	}
	return true
}
func (u *unibus) command() bool {
	var p [8]byte
	if !u.dma(u.pcb, p[:], false) {
		return false
	}
	addr := le.Uint32(p[2:]) & 0x3ffff

	u.lastFunction = p[0]
	switch p[0] {
	case 0:
		return true
	case 2:
		return u.dma(u.pcb+2, u.factory[:], true)
	case 4:
		return u.dma(u.pcb+2, u.mac[:], true)
	case 5:
		copy(u.mac[:], p[2:])
		return true
	case 7: // Write multicast address list
		count := int(p[5])
		if count > 10 {
			return false
		}
		list := make([][6]byte, count)
		for i := range list {
			if !u.dma(addr+uint32(i*6), list[i][:], false) {
				return false
			}
		}
		u.multicast = list
		return true
	case 9:
		var f [12]byte
		if !u.dma(addr, f[:], false) {
			return false
		}
		parse := func(b []byte) ring {
			return ring{base: le.Uint32(b) & 0x3ffff, stride: uint32(b[3]) * 2, length: uint32(le.Uint16(b[4:]))}
		}
		tx, rx := parse(f[:]), parse(f[6:])
		if tx.stride < 8 || rx.stride < 8 || tx.length == 0 || rx.length < 2 {
			return false
		}
		u.tx, u.rx = tx, rx
		return true
	case 18: // MOP System ID with the controller's factory address.
		var id [54]byte
		for i, w := range []uint16{0x260, 28, 7, 0, 1, 0x0303, 0, 2, 0x0502, 0x0700, 0x0600} {
			le.PutUint16(id[22+2*i:], w)
		}
		copy(id[44:50], u.factory[:])
		le.PutUint16(id[50:], 100)
		le.PutUint16(id[52:], 0x0b01)
		return u.dma(addr, id[:], true)
	case 19:
		return u.dma(addr, make([]byte, 2*int(le.Uint16(p[6:]))), false)
	case 10, 11:
		var stats [68]byte
		le.PutUint16(stats[:], 68)
		le.PutUint32(stats[4:], uint32(u.received))
		le.PutUint32(stats[28:], uint32(u.sent))
		ok := u.dma(addr, stats[:], true)
		if ok && p[0] == 11 {
			u.sent, u.received = 0, 0
		}
		return ok
	case 12:
		le.PutUint16(p[2:], u.mode)
	case 13:
		u.mode = le.Uint16(p[2:])
		return true
	case 14, 15:
		le.PutUint16(p[2:], 0)
		le.PutUint16(p[4:], 10)
		le.PutUint16(p[6:], 32)
	default:
		return false
	}
	return u.dma(u.pcb+2, p[2:], true)
}
func (u *unibus) transmit() {
	for i := uint32(0); i < u.tx.length; i++ {
		var d [8]byte
		a := u.tx.descriptor()
		if !u.dma(a, d[:], false) || d[5]&128 == 0 {
			return
		}
		n := int(le.Uint16(d[:]))
		flags := d[5]
		if flags&2 != 0 {
			u.frame = nil
		}
		if n > ethernet.MaxFrame-len(u.frame) {
			d[5] |= 64
		} else {
			part := make([]byte, n)
			if !u.dma(le.Uint32(d[2:])&0x3ffff, part, false) {
				d[5] |= 64
			} else {
				u.frame = append(u.frame, part...)
			}
		}
		if flags&1 != 0 && len(u.frame) >= 14 {
			if len(u.frame) < 60 {
				u.frame = append(u.frame, make([]byte, 60-len(u.frame))...)
			}
			copy(u.frame[6:12], u.mac[:])
			if u.endpoint.Send(u.frame) != nil {
				d[5] |= 64
			}
			u.sent++
			u.frame = nil
		}
		d[5] &^= 128
		if !u.dma(a+4, d[4:], true) {
			return
		}
		u.tx.next()
		u.signal(0x1000)
	}
}
func (u *unibus) receive() {
	if u.csr[1] != 3 || u.rx.length == 0 {
		return
	}
	f := u.endpoint.Receive()
	if len(f) < 14 {
		return
	}
	dest := [6]byte(f[:6])
	broadcast := [6]byte{255, 255, 255, 255, 255, 255}
	if u.mode&0x8000 == 0 && dest != u.mac && dest != broadcast &&
		!(dest[0]&1 != 0 && (u.mode&0x4000 != 0 || slices.Contains(u.multicast, dest))) {
		return
	}
	var d [8]byte
	a := u.rx.descriptor()
	if !u.dma(a, d[:], false) || d[5]&128 == 0 {
		u.signal(0x400)
		return
	}
	crc := crc32.ChecksumIEEE(f)
	f = le.AppendUint32(f, crc)
	d[5] = 3
	if len(f) > int(le.Uint16(d[:])) || !u.dma(le.Uint32(d[2:])&0x3ffff, f, true) {
		d[5] |= 64
	}
	le.PutUint16(d[6:], uint16(len(f)))
	if u.dma(a+4, d[4:], true) {
		u.received++
		u.rx.next()
		u.signal(0x2000)
	}
}
