package cc

import "fmt"

const legacyVirtioQueueMax = 128

// virtioMMIO implements both MMIO transport revisions with the same split
// queues used by the PCI transport.
type virtioMMIO struct {
	base                                   uint64
	modern                                 bool
	memory                                 virtioDMA
	irq                                    func(bool) error
	deviceID                               uint32
	features                               func(uint32) uint32
	config                                 func() [64]byte
	request                                func(uint16, []virtioBuffer) (uint32, bool, error)
	reset                                  func()
	queues                                 []inputQueue
	hostFeatures, guestFeatures, selection uint32
	driverFeatures                         [2]uint32
	pageSize, align                        uint32
	status, interrupt                      uint32
}

func (v *virtioMMIO) Contains(address uint64, size int) bool {
	if address < v.base || address-v.base >= 0x200 || (size != 1 && size != 2 && size != 4) || address%uint64(size) != 0 {
		return false
	}
	return address-v.base >= 0x100 || size == 4
}

func (v *virtioMMIO) Read(address uint64, size int) (uint64, error) {
	offset := address - v.base
	if offset >= 0x100 {
		if v.config == nil {
			return 0, nil
		}
		config := v.config()
		if offset-0x100+uint64(size) > uint64(len(config)) {
			return 0, nil
		}
		return loadLE(config[offset-0x100:], size), nil
	}
	switch offset {
	case 0:
		return 0x74726976, nil
	case 4:
		if v.modern {
			return 2, nil
		}
		return 1, nil
	case 8:
		return uint64(v.deviceID), nil
	case 0x0c:
		return 0x1af4, nil
	case 0x10:
		if v.hostFeatures == 0 || v.modern {
			return uint64(v.features(v.hostFeatures)), nil
		}
	case 0x34:
		if v.selection < uint32(len(v.queues)) {
			return legacyVirtioQueueMax, nil
		}
	case 0x40:
		if !v.modern && v.selection == 0 && v.queues[0].ready {
			return v.queues[0].desc / uint64(v.pageSize), nil
		}
	case 0x44:
		if v.modern && v.selection < uint32(len(v.queues)) && v.queues[v.selection].ready {
			return 1, nil
		}
	case 0x60:
		return uint64(v.interrupt), nil
	case 0x70:
		return uint64(v.status), nil
	}
	return 0, nil
}

func (v *virtioMMIO) Write(address uint64, _ int, value uint64) error {
	word := uint32(value)
	switch address - v.base {
	case 0x14:
		v.hostFeatures = word
	case 0x20:
		if v.modern {
			if v.guestFeatures < 2 {
				v.driverFeatures[v.guestFeatures] = word
			}
			return nil
		}
		if v.guestFeatures == 0 && word & ^v.features(0) != 0 {
			return fmt.Errorf("virtio MMIO: unsupported guest features %#x", word)
		}
	case 0x24:
		v.guestFeatures = word
	case 0x28:
		if v.modern {
			return nil
		}
		if v.queues[0].ready || word < 4096 || word > 65536 || word&(word-1) != 0 {
			return fmt.Errorf("virtio MMIO: invalid page size")
		}
		v.pageSize = word
	case 0x30:
		v.selection = word
	case 0x38:
		if v.selection < uint32(len(v.queues)) && (!v.modern || !v.queues[v.selection].ready) {
			v.queues[v.selection].size = word
		}
	case 0x3c:
		if !v.modern && v.selection == 0 {
			v.align = word
		}
	case 0x40:
		if !v.modern && v.selection == 0 {
			return v.setPFN(word)
		}
	case 0x44:
		if v.modern && v.selection < uint32(len(v.queues)) && word == 1 && !v.queues[v.selection].ready {
			return v.enableQueue(v.selection, v.queues[v.selection])
		}
	case 0x50:
		if word >= uint32(len(v.queues)) || !v.queues[word].ready || !v.driverReady() {
			return fmt.Errorf("virtio MMIO: notification before driver ready")
		}
		return v.process(uint16(word))
	case 0x64:
		v.interrupt &^= word
		return v.irq(v.interrupt != 0)
	case 0x70:
		v.status = word
		if v.modern && word&8 != 0 && !v.validFeatures() {
			v.status &^= 8
		}
		if word == 0 {
			clear(v.queues)
			if v.reset != nil {
				v.reset()
			}
			v.driverFeatures = [2]uint32{}
			v.hostFeatures, v.guestFeatures, v.selection = 0, 0, 0
			// GuestPageSize is a transport register. Early Linux advertises
			// it before resetting the attached virtio device.
			v.align = 0
			v.interrupt = 0
			return v.irq(false)
		}
	case 0x80, 0x84, 0x90, 0x94, 0xa0, 0xa4:
		if v.modern && v.selection < uint32(len(v.queues)) && !v.queues[v.selection].ready {
			offset := address - v.base
			queue := &v.queues[v.selection]
			register := &queue.desc
			switch offset &^ 4 {
			case 0x90:
				register = &queue.avail
			case 0xa0:
				register = &queue.used
			}
			shift := (offset & 4) * 8
			mask := uint64(0xffffffff) << shift
			*register = (*register &^ mask) | uint64(word)<<shift
		}
	}
	return nil
}

func (v *virtioMMIO) driverReady() bool {
	required := uint32(7)
	if v.modern {
		required |= 8 // FEATURES_OK
	}
	return v.status&(required|0xc0) == required
}

func (v *virtioMMIO) process(queue uint16) error {
	assert, err := processVirtioQueue(&v.queues[queue], v.memory, func(parts []virtioBuffer) (uint32, bool, error) {
		return v.request(queue, parts)
	})
	if err != nil || !assert {
		return err
	}
	v.interrupt |= 1
	return v.irq(true)
}

func (v *virtioMMIO) validFeatures() bool {
	return v.driverFeatures[1] == 1 && v.driverFeatures[0] & ^v.features(0) == 0
}

func (v *virtioMMIO) setPFN(word uint32) error {
	if word == 0 {
		v.queues[0] = inputQueue{size: v.queues[0].size}
		return nil
	}
	n, alignment := v.queues[0].size, uint64(v.align)
	if v.pageSize == 0 || alignment < 4 || alignment > 65536 || alignment&(alignment-1) != 0 || n == 0 || n > legacyVirtioQueueMax || n&(n-1) != 0 {
		return fmt.Errorf("virtio MMIO: invalid queue geometry: size %d, alignment %d, page size %d", n, alignment, v.pageSize)
	}
	q := inputQueue{desc: uint64(word) * uint64(v.pageSize)}
	q.avail = q.desc + 16*uint64(n)
	q.used = (q.avail + 6 + 2*uint64(n) + alignment - 1) &^ (alignment - 1)
	q.size = n
	return v.enableQueue(0, q)
}

func (v *virtioMMIO) enableQueue(index uint32, q inputQueue) error {
	n := q.size
	if n == 0 || n > legacyVirtioQueueMax || n&(n-1) != 0 ||
		q.desc&15 != 0 || q.avail&1 != 0 || q.used&3 != 0 {
		return fmt.Errorf("virtio MMIO: invalid split queue geometry")
	}
	for _, region := range []struct {
		address, length uint64
		write           bool
	}{
		{q.desc, 16 * uint64(n), false}, {q.avail, 6 + 2*uint64(n), false}, {q.used, 6 + 8*uint64(n), true},
	} {
		if _, err := v.memory(region.address, region.length, region.write); err != nil {
			return err
		}
	}
	q.size, q.ready = n, true
	v.queues[index] = q
	return nil
}
