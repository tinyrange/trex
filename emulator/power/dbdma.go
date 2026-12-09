package power

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	dbdmaRun    = 0x8000
	dbdmaPause  = 0x4000
	dbdmaFlush  = 0x2000
	dbdmaWake   = 0x1000
	dbdmaDead   = 0x0800
	dbdmaActive = 0x0400
	dbdmaBranch = 0x0100
)

var dbdmaSilence [1 << 16]byte

type dbdmaChannel struct {
	registers   [16]uint32
	complete    uint64
	transferred uint64
}

type dbdmaSerial struct {
	receive  func([]byte) int
	transmit func([]byte) (int, error)
}

func (d *dbdmaChannel) access(offset uint64, write bool, data uint64) (uint64, error) {
	index := offset / 4
	if index >= uint64(len(d.registers)) || offset&3 != 0 {
		return 0, fmt.Errorf("invalid DBDMA register offset %#x", offset)
	}
	if write {
		value := bits.ReverseBytes32(uint32(data))
		switch index {
		case 0:
			status := d.registers[1]
			mask := value >> 16 & (dbdmaRun | dbdmaPause | dbdmaFlush | dbdmaWake | 0xff)
			status = status&^mask | value&mask
			if status&dbdmaRun == 0 {
				status &^= dbdmaDead | dbdmaBranch
				d.complete, d.transferred = 0, 0
			}
			if status&dbdmaRun != 0 && status&(dbdmaPause|dbdmaDead) == 0 {
				if value&mask&(dbdmaRun|dbdmaWake) != 0 || d.registers[1]&dbdmaPause != 0 {
					status |= dbdmaActive
				}
			} else {
				status &^= dbdmaActive
			}
			d.registers[0] = value
			d.registers[1] = status &^ (dbdmaFlush | dbdmaWake)
		case 1: // Read-only status.
		case 3:
			d.registers[index] = value &^ 15
			d.complete, d.transferred = 0, 0
		default:
			d.registers[index] = value
		}
	}
	return uint64(bits.ReverseBytes32(d.registers[index])), nil
}

func (d *dbdmaChannel) poll(m *Machine, sound *burgundy, serial dbdmaSerial, now uint64) (bool, error) {
	if d.registers[1]&dbdmaActive == 0 || d.complete > now {
		return false, nil
	}
	base := uint64(d.registers[2])<<32 | uint64(d.registers[3])
	if base > uint64(len(m.Mem))-16 {
		d.fault()
		return false, nil
	}
	desc := m.Mem[base : base+16]
	count := uint64(binary.LittleEndian.Uint16(desc))
	op := binary.LittleEndian.Uint16(desc[2:])
	status := d.registers[1]
	if d.complete == 0 && d.transferred == 0 && dbdmaSelected(uint32(op&3), status, d.registers[6]) {
		return false, nil
	}
	branch := op >> 2 & 3
	switch op >> 12 {
	case 0, 1, 2, 3: // OUTPUT_MORE, OUTPUT_LAST, INPUT_MORE, INPUT_LAST.
		input := op>>12 >= 2
		if sound == nil && (input && serial.receive == nil || !input && serial.transmit == nil) {
			return false, fmt.Errorf("DBDMA stream descriptor at %#x has no attached transfer endpoint", base)
		}
		if op&0x700 != 0 {
			return false, fmt.Errorf("unsupported DBDMA stream key %#x at %#x", op&0x700, base)
		}
		address := uint64(d.registers[11])<<32 | uint64(binary.LittleEndian.Uint32(desc[4:]))
		if address > uint64(len(m.Mem)) || count > uint64(len(m.Mem))-address || d.transferred > count {
			d.fault()
			return false, nil
		}
		switch {
		case sound == nil:
			n, err := serial.transfer(m, address+d.transferred, count-d.transferred, input)
			if err != nil {
				return false, err
			}
			d.transferred += uint64(n)
			if d.transferred < count {
				return false, nil
			}
		case d.complete == 0 && count > 0:
			d.complete = now + sound.duration(count)
			return false, nil
		case !input:
			sound.consume(m.Mem[address : address+count])
		default:
			// The audio input ADC receives silence when no source is connected.
			if err := m.WriteReal(address, dbdmaSilence[:count]); err != nil {
				return false, err
			}
		}
	case 4, 5: // STORE_QUAD or LOAD_QUAD.
		key := op & 0x700
		if key < 0x500 {
			// Stream keys cannot address immediate memory transfers.
			d.fault()
			return false, nil
		}
		if key != 0x600 {
			return false, fmt.Errorf("DBDMA immediate transfer uses unmodeled address space %#x", key)
		}
		// Count encodings 0/1, 2/3 and 4–7 represent 1, 2 and 4 bytes.
		size := [...]uint64{1, 1, 2, 2, 4, 4, 4, 4}[count&7]
		address := uint64(d.registers[11])<<32 | uint64(binary.LittleEndian.Uint32(desc[4:]))
		address &^= size - 1
		write := op>>12 == 4
		var value [4]byte
		if write {
			copy(value[:], desc[8:8+size])
		}
		mapped, err := dbdmaSystemTransfer(m, address, value[:size], write)
		if err != nil {
			return false, err
		}
		if !mapped {
			d.fault()
			return false, nil
		}
		branch = 0 // Branch bits are reserved for immediate transfers.
		if !write {
			if err := m.WriteReal(base+8, value[:]); err != nil {
				return false, err
			}
		}
	case 6: // NOP.
	case 7: // STOP.
		d.registers[1] &^= dbdmaActive
		d.complete, d.transferred = 0, 0
		return false, nil
	default:
		return false, fmt.Errorf("unsupported DBDMA command %#x at %#x", op, base)
	}
	d.complete, d.transferred = 0, 0
	next := base + 16
	status &^= dbdmaBranch
	if dbdmaSelected(uint32(branch), status, d.registers[5]) {
		next = uint64(d.registers[12])<<32 | uint64(binary.LittleEndian.Uint32(desc[8:])&^15)
		status |= dbdmaBranch
	}
	var result [4]byte
	binary.LittleEndian.PutUint16(result[2:], uint16(status))
	if err := m.WriteReal(base+12, result[:]); err != nil {
		return false, err
	}
	d.registers[1], d.registers[2], d.registers[3] = status, uint32(next>>32), uint32(next)
	return dbdmaSelected(uint32(op>>4&3), status, d.registers[4]), nil
}

func (s dbdmaSerial) transfer(m *Machine, address, count uint64, input bool) (int, error) {
	if !input {
		return s.transmit(m.Mem[address : address+count])
	}
	// An armed SCC receive descriptor stays pending while its FIFO is empty.
	var data [64]byte
	n := s.receive(data[:min(uint64(len(data)), count)])
	if n == 0 {
		return 0, nil
	}
	return n, m.WriteReal(address, data[:n])
}

// Key 6 addresses system memory space, including PCI MMIO. Copy bytes in bus
// order regardless of the CPU's effective address mapping.
func dbdmaSystemTransfer(m *Machine, address uint64, data []byte, write bool) (bool, error) {
	size := len(data)
	if address <= uint64(len(m.Mem)) && uint64(size) <= uint64(len(m.Mem))-address {
		if write {
			return true, m.WriteReal(address, data)
		}
		copy(data, m.Mem[address:address+uint64(size)])
		return true, nil
	}
	if !m.grackle.contains(address) {
		return false, nil
	}
	value, ok := m.grackle.cycle(m.CPUs[0], address, size, write, loadBE(data, size))
	if ok && !write {
		storeBE(data, size, value)
	}
	return ok, nil
}

func (d *dbdmaChannel) fault() {
	d.registers[1] = d.registers[1]&^dbdmaActive | dbdmaDead
	d.complete, d.transferred = 0, 0
}

func dbdmaSelected(mode, status, selection uint32) bool {
	match := (status^selection)&(selection>>16&0xff) == 0
	return mode == 3 || mode == 1 && match || mode == 2 && !match
}
