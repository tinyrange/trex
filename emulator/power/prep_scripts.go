package power

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/scsi"
)

const (
	ncrDataOut    = 0
	ncrDataIn     = 1
	ncrCommand    = 2
	ncrStatus     = 3
	ncrMessageOut = 6
	ncrMessageIn  = 7
)

func (s *prepSCSI) word(r int) uint32   { return binary.LittleEndian.Uint32(s.reg[r:]) }
func (s *prepSCSI) put(r int, v uint32) { binary.LittleEndian.PutUint32(s.reg[r:], v) }

// PCI master cycles address RAM through the inbound PReP window. A 53C810
// script can also copy to or from its own registers, commonly SCRATCH and DSA.
func (s *prepSCSI) bus(m *Machine, addr, count uint32) ([]byte, bool) {
	if addr&0x80000000 != 0 {
		start := uint64(addr & 0x7fffffff)
		end := start + uint64(count)
		if end <= uint64(len(m.Mem)) {
			return m.Mem[start:end], true
		}
	} else {
		for _, bar := range []int{16, 20} {
			base := binary.LittleEndian.Uint32(m.prep.pciSCSI.config[bar:]) &^ 255
			if off := addr - base; off < 256 && count <= 128-(off&127) {
				return s.reg[off&127 : (off&127)+count], true
			}
		}
	}
	s.reg[0xc] |= 0x20 // PCI bus fault
	return nil, false
}

func (s *prepSCSI) readWord(m *Machine, addr uint32) (uint32, bool) {
	data, ok := s.bus(m, addr, 4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data), true
}

func (s *prepSCSI) dmaWrite(m *Machine, addr uint32, data []byte) bool {
	dst, ok := s.bus(m, addr, uint32(len(data)))
	if !ok {
		return false
	}
	copy(dst, data)
	if addr&0x80000000 != 0 && len(data) != 0 {
		m.stored(nil, uint64(addr&0x7fffffff), len(data))
	}
	return true
}

func (s *prepSCSI) phase(p byte) {
	s.reg[0xe] = s.reg[0xe]&^7 | p
	s.reg[0xb] = s.reg[0xb]&^7 | p
}

func (s *prepSCSI) discardConnection() {
	s.reg[1] &^= 0x10
	s.reg[0xb] = 0
	s.cdb, s.data, s.msg = nil, nil, nil
	s.need = 0
}

func (s *prepSCSI) complete(m *Machine) bool {
	var res scsi.Result
	var err error
	switch {
	case s.lun != 0 && len(s.cdb) >= 6 && s.cdb[0] == 0x12:
		inquiry := make([]byte, 36)
		inquiry[0], inquiry[2], inquiry[3], inquiry[4] = 0x7f, 2, 2, 31
		res.Data = inquiry[:min(len(inquiry), int(s.cdb[4]))]
	case s.lun != 0:
		res = scsi.CheckCondition(5, 0x25, 0)
	case s.target == 2:
		res, err = s.cd.ExecuteDataFrom(0, s.cdb, s.data)
	default:
		res, err = s.disk.Execute(s.cdb, s.data)
	}
	if err != nil {
		m.CPUs[0].Stop("device", fmt.Sprintf("53C810 target %d command %x: %v", s.target, s.cdb, err))
		return false
	}
	s.status, s.data = res.Status, res.Data
	if len(s.data) > 0 {
		s.phase(ncrDataIn)
	} else {
		s.phase(ncrStatus)
	}
	return true
}

func (s *prepSCSI) messageOut(data []byte) {
	for len(data) > 0 {
		v := data[0]
		data = data[1:]
		switch {
		case v&0x80 != 0:
			s.lun = v & 7
		case v == 0x20 || v == 0x21 || v == 0x22:
			if len(data) > 0 {
				data = data[1:]
			}
		case v == 1:
			if len(data) == 0 || int(data[0])+1 > len(data) {
				s.msg = []byte{7}
				break
			}
			n := int(data[0])
			ext := data[1 : n+1]
			data = data[n+1:]
			switch {
			case len(ext) == 3 && ext[0] == 1:
				s.msg = []byte{1, 3, 1, ext[1], 0} // asynchronous transfer
			case len(ext) == 2 && ext[0] == 3:
				s.msg = []byte{1, 2, 3, 0} // narrow bus
			default:
				s.msg = []byte{7}
			}
		case v == 0x0c || v == 6:
			s.discardConnection()
			return
		case v != 7 && v != 8:
			s.msg = []byte{7}
		}
	}
	if len(s.msg) > 0 {
		s.phase(ncrMessageIn)
	} else {
		s.phase(ncrCommand)
	}
}

func (s *prepSCSI) move(m *Machine, op, addr uint32) bool {
	n := op & 0xffffff
	var ok bool
	if op&(1<<29) != 0 {
		addr, ok = s.readWord(m, addr)
		if !ok {
			return false
		}
	} else if op&(1<<28) != 0 {
		table := s.word(0x10) + uint32(int32(addr<<8)>>8)
		n, ok = s.readWord(m, table)
		if !ok {
			return false
		}
		n &= 0xffffff
		addr, ok = s.readWord(m, table+4)
		if !ok {
			return false
		}
	}
	s.put(0x24, op&0xff000000|n)
	s.put(0x28, addr)
	phase := byte(op>>24) & 7
	if phase != s.reg[0xe]&7 {
		s.reg[0x42] |= 0x80
		return false
	}
	buf, ok := s.bus(m, addr, n)
	if !ok {
		return false
	}
	done := int(n)
	switch phase {
	case ncrMessageOut:
		s.messageOut(buf)
	case ncrCommand:
		s.cdb = append(s.cdb[:0], buf...)
		s.data = nil
		s.need = 0
		if s.target == 2 && s.lun == 0 && len(s.cdb) >= 6 {
			switch s.cdb[0] {
			case 0x15:
				s.need = uint32(s.cdb[4])
			case 0x55:
				if len(s.cdb) >= 10 {
					s.need = uint32(binary.BigEndian.Uint16(s.cdb[7:9]))
				}
			}
		}
		if s.target == 0 && s.lun == 0 {
			var err error
			s.need, err = s.disk.DataOutSize(s.cdb)
			if err != nil {
				m.CPUs[0].Stop("device", err.Error())
				return false
			}
		}
		if s.need > 0 {
			s.phase(ncrDataOut)
		} else if !s.complete(m) {
			return false
		}
	case ncrDataOut:
		done = min(done, int(s.need)-len(s.data))
		s.data = append(s.data, buf[:done]...)
		if len(s.data) == int(s.need) && !s.complete(m) {
			return false
		}
	case ncrDataIn:
		done = min(done, len(s.data))
		if !s.dmaWrite(m, addr, s.data[:done]) {
			return false
		}
		s.data = s.data[done:]
		if len(s.data) == 0 {
			s.phase(ncrStatus)
		}
	case ncrStatus:
		done = min(done, 1)
		if !s.dmaWrite(m, addr, []byte{s.status}[:done]) {
			return false
		}
		s.msg = []byte{0}
		s.phase(ncrMessageIn)
	case ncrMessageIn:
		done = min(done, len(s.msg))
		if !s.dmaWrite(m, addr, s.msg[:done]) {
			return false
		}
		s.msg = s.msg[done:]
		s.reg[0xb] |= 0x40 // CPU/SCRIPTS releases ACK after inspecting SFBR
	default:
		s.reg[0xc] |= 1
		return false
	}
	if done > 0 {
		s.reg[8] = buf[0]
	}
	s.reg[0x20] = byte(n-uint32(done)) & 0x7f
	s.put(0x28, addr+uint32(done))
	s.put(0x24, op&0xff000000|n-uint32(done))
	if uint32(done) != n {
		s.reg[0x42] |= 0x80
		return false
	}
	return true
}

func (s *prepSCSI) alu(op uint32, class uint32) {
	r := byte(op>>16) & 0x7f
	a, b := s.reg[r], byte(op>>8)
	if class == 5 {
		a = s.reg[8]
	}
	if class == 7 && op&0x800000 != 0 {
		b = s.reg[8]
	}
	carry := s.carry
	switch (op >> 24) & 7 {
	case 0:
		a = b
	case 1:
		s.carry = a >> 7
		a = a<<1 | carry
	case 2:
		a |= b
	case 3:
		a ^= b
	case 4:
		a &= b
	case 5:
		s.carry = a & 1
		a = a>>1 | carry<<7
	case 6, 7:
		if op&(1<<24) == 0 {
			carry = 0
		}
		v := uint16(a) + uint16(b) + uint16(carry)
		a, s.carry = byte(v), byte(v>>8)
	}
	if class == 6 {
		r = 8
	}
	s.reg[r] = a
}

func (s *prepSCSI) execute(m *Machine) {
	s.waiting = false
	for i := 0; i < 8192; i++ {
		pc := s.word(0x2c)
		op, ok := s.readWord(m, pc)
		if !ok {
			return
		}
		arg, ok := s.readWord(m, pc+4)
		if !ok {
			return
		}
		next := pc + 8
		s.put(0x2c, next)
		s.put(0x30, arg)
		s.reg[0x27] = byte(op >> 24)
		class := (op >> 27) & 7
		// Selection runs concurrently with register operations. In particular
		// the AIX script sets its command tag in SCRATCH before waiting for
		// a SCSI phase. The interrupt handler relies on that tag on timeout.
		if s.reg[0x43]&4 != 0 && (op>>30 == 0 || op>>30 == 2) {
			return
		}
		switch op >> 30 {
		case 0:
			if !s.move(m, op, arg) {
				return
			}
		case 1:
			if op&0x04000000 != 0 {
				arg = next + uint32(int32(arg<<8)>>8)
			}
			switch class {
			case 0:
				id := op
				if op&0x02000000 != 0 {
					id, ok = s.readWord(m, s.word(0x10)+uint32(int32(op<<8)>>8))
					if !ok {
						return
					}
				}
				s.target = byte(id>>16) & 7
				s.reg[6] = s.target
				if s.target != 0 && s.target != 2 || s.target == 0 && s.disk == nil || s.target == 2 && s.cd == nil {
					s.reg[0x43] |= 4
					s.discardConnection()
					continue
				}
				s.discardConnection()
				s.lun = 0
				s.reg[1] |= 0x10
				s.reg[0xb] |= 0x20
				if op&0x01000000 != 0 {
					s.phase(ncrMessageOut)
				} else {
					s.phase(ncrCommand)
				}
			case 1:
				s.discardConnection()
			case 2:
				if s.reg[0x14]&0x20 == 0 {
					s.waiting = true
					s.wake = arg
					return
				}
				s.put(0x2c, arg)
			case 3, 4:
				set := class == 3
				if op&0x400 != 0 {
					s.carry = 0
					if set {
						s.carry = 1
					}
				}
				signals := byte(op) & 0x48
				if set {
					s.reg[0xb] |= signals
				} else {
					s.reg[0xb] &^= signals
				}
				if set && signals&8 != 0 {
					s.phase(ncrMessageOut)
				}
				if !set && signals&0x40 != 0 && s.reg[0xe]&7 == ncrMessageIn && len(s.msg) == 0 {
					s.phase(ncrCommand)
				}
			default:
				s.alu(op, class)
			}
		case 2:
			want := op&0x80000 != 0
			if op&0x2e0000 == 0 {
				continue
			}
			if op&0x200000 != 0 && (s.carry != 0) != want {
				continue
			}
			if op&0x020000 != 0 && (byte(op>>24)&7 == s.reg[0xe]&7) != want {
				continue
			}
			if op&0x040000 != 0 && ((s.reg[8]^byte(op))&^byte(op>>8) == 0) != want {
				continue
			}
			if op&0x800000 != 0 {
				arg = next + uint32(int32(arg<<8)>>8)
			}
			switch class {
			case 0:
				s.put(0x2c, arg)
			case 1:
				s.put(0x1c, next)
				s.put(0x2c, arg)
			case 2:
				s.put(0x2c, s.word(0x1c))
			case 3:
				s.reg[0xc] |= 4
				return
			default:
				s.reg[0xc] |= 1
				return
			}
		case 3:
			if op&0x20000000 != 0 {
				s.reg[0xc] |= 1
				return
			}
			dst, ok := s.readWord(m, next)
			if !ok {
				return
			}
			s.put(0x2c, next+4)
			src, ok := s.bus(m, arg, op&0xffffff)
			if !ok {
				return
			}
			if !s.dmaWrite(m, dst, src) {
				return
			}
		}
		if s.reg[0x3b]&0x10 != 0 {
			s.reg[0xc] |= 8
			return
		}
	}
	m.CPUs[0].Stop("device", fmt.Sprintf("53C810 active at DSP %#x after 8192 instructions", s.word(0x2c)))
}
