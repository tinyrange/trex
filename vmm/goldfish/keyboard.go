package goldfish

import "fmt"

const (
	inputTypePage = 0x10000
	inputKeyPage  = inputTypePage | 1
	inputAxesPage = 0x20003
	inputKey      = 1
)

// Keyboard is the Goldfish events device configured as a keyboard and buttons.
// The guest reads Linux input event triplets, one word at a time.
type Keyboard struct {
	IRQ func(bool)

	page  uint32
	ready bool
	keys  [64]byte
	queue [192]uint32
	head  int
	count int
}

func NewKeyboard(irq func(bool)) *Keyboard {
	k := &Keyboard{IRQ: irq}
	for _, keyRange := range [][2]uint32{{1, 0xff}, {0x160, 0x1ff}} {
		for code := keyRange[0]; code <= keyRange[1]; code++ {
			k.keys[code/8] |= 1 << (code % 8)
		}
	}
	return k
}

func (k *Keyboard) Key(code uint32, down bool) error {
	if code/8 >= uint32(len(k.keys)) || k.keys[code/8]&(1<<(code%8)) == 0 {
		return fmt.Errorf("Goldfish keyboard: unsupported Linux key code %d", code)
	}
	if k.count+3 > len(k.queue) {
		return fmt.Errorf("Goldfish keyboard: event queue is full")
	}
	var value uint32
	if down {
		value = 1
	}
	for _, word := range [...]uint32{inputKey, code, value} {
		k.queue[(k.head+k.count)%len(k.queue)] = word
		k.count++
	}
	k.updateIRQ()
	return nil
}

func (k *Keyboard) updateIRQ() {
	if k.IRQ != nil {
		k.IRQ(k.ready && k.count != 0)
	}
}

func (k *Keyboard) capability() []byte {
	switch k.page {
	case 0:
		return []byte("qwerty")
	case inputTypePage:
		return []byte{1 << inputKey}
	case inputKeyPage:
		return k.keys[:]
	default:
		return nil
	}
}

func (k *Keyboard) Read(offset uint32, width int) (uint32, error) {
	switch {
	case offset == 0 && width == 4:
		if k.count == 0 {
			return 0, nil
		}
		word := k.queue[k.head]
		k.head = (k.head + 1) % len(k.queue)
		k.count--
		k.updateIRQ()
		return word, nil
	case offset == 4 && width == 4:
		if k.page == inputAxesPage {
			// The kernel finishes probing after reading the axis page length.
			k.ready = true
			k.updateIRQ()
		}
		return uint32(len(k.capability())), nil
	case offset >= 8 && (width == 1 || width == 4):
		data := k.capability()
		if offset-8 < uint32(len(data)) {
			return uint32(data[offset-8]), nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("Goldfish keyboard: invalid read %#x/%d", offset, width)
	}
}

func (k *Keyboard) Write(offset uint32, width int, value uint32) error {
	if offset != 0 || width != 4 {
		return fmt.Errorf("Goldfish keyboard: invalid write %#x/%d", offset, width)
	}
	k.page = value
	return nil
}
