package power

import "maps"

// The 32 MiB configuration has two 16 MiB banks, each with two Intel
// 28F640J3 chips in parallel on a 32-bit bus.
const (
	cisco2600FlashBase = 0x60000000
	ciscoFlashBank     = 16 << 20
	cisco2600FlashSize = 2 * ciscoFlashBank
	ciscoFlashBlock    = 256 << 10
	ciscoFlashPage     = 4096
	flashBufferCount   = 0xe8
	flashBufferData    = 0xf1 // internal command states
	flashBufferConfirm = 0xf2
)

type cisco2600Flash struct {
	chips          [2][2]ciscoFlashChip
	pages          map[uint32][ciscoFlashPage]byte
	programVoltage bool
}

type ciscoFlashChip struct {
	mode, status          byte
	locks                 uint64
	buffer                [16]uint16
	bufferBlock           uint32
	bufferStart           uint32
	bufferCount, buffered uint8
}

func (f *cisco2600Flash) clone() *cisco2600Flash {
	if f == nil {
		return nil
	}
	result := *f
	result.pages = maps.Clone(f.pages)
	return &result
}

func (f *cisco2600Flash) access(address uint64, n int, write bool, value uint64) (uint64, bool) {
	offset := address - cisco2600FlashBase
	if offset >= cisco2600FlashSize || offset+uint64(n) > cisco2600FlashSize ||
		(n != 1 && n != 2 && n != 4) || offset%uint64(n) != 0 {
		return 0, false
	}
	var result uint64
	for i := 0; i < n; {
		at := uint32(offset) + uint32(i)
		width := min(n-i, 2-int(at&1))
		shift := 8 * (n - i - width)
		word := uint16(value >> shift)
		chip := &f.chips[at/ciscoFlashBank][(at>>1)&1]
		if write {
			f.write(chip, at, width, word)
		} else {
			word = f.read(chip, at&^1)
			if width == 1 {
				word = (word >> (8 * (1 - at&1))) & 0xff
			}
			result = result<<uint(8*width) | uint64(word)
		}
		i += width
	}
	return result, true
}

func (f *cisco2600Flash) read(chip *ciscoFlashChip, address uint32) uint16 {
	switch chip.mode {
	case 0x90:
		switch (address % ciscoFlashBlock) / 4 {
		case 0:
			return 0x89
		case 1:
			return 0x17
		case 2:
			return uint16(chip.locks >> flashBlock(address) & 1)
		}
		return 0
	case 0x70, 0x60, 0x20, 0x40, flashBufferCount, flashBufferData, flashBufferConfirm:
		return uint16(0x80 | chip.status)
	}
	index, offset := address/ciscoFlashPage, address%ciscoFlashPage
	if page, ok := f.pages[index]; ok {
		return uint16(page[offset])<<8 | uint16(page[offset+1])
	}
	return 0xffff
}

func flashBlock(address uint32) uint32 { return address % ciscoFlashBank / ciscoFlashBlock }

func (f *cisco2600Flash) write(chip *ciscoFlashChip, address uint32, width int, value uint16) {
	command := byte(value)
	block := uint64(1) << flashBlock(address)
	if chip.mode == 0x40 {
		if !f.programVoltage {
			chip.status |= 0x18
		} else if chip.locks&block == 0 {
			f.program(chip, address, width, value)
		} else {
			chip.status |= 0x12
		}
		chip.mode = 0x70
		return
	}
	if width == 1 && address&1 == 0 {
		return
	}
	switch chip.mode {
	case flashBufferCount:
		if width != 2 || value >= uint16(len(chip.buffer)) || address/ciscoFlashBlock != chip.bufferBlock {
			chip.endBuffer(0x30)
		} else {
			chip.bufferCount, chip.buffered = uint8(value)+1, 0
			chip.mode = flashBufferData
		}
		return
	case flashBufferData:
		if chip.buffered == 0 {
			chip.bufferStart = address
		}
		if width != 2 || address != chip.bufferStart+4*uint32(chip.buffered) ||
			address/ciscoFlashBlock != chip.bufferBlock {
			chip.endBuffer(0x30)
			return
		}
		chip.buffer[chip.buffered] = value
		chip.buffered++
		if chip.buffered == chip.bufferCount {
			chip.mode = flashBufferConfirm
		}
		return
	case flashBufferConfirm:
		if command != 0xd0 || address/ciscoFlashBlock != chip.bufferBlock {
			chip.endBuffer(0x30)
			return
		}
		if !f.programVoltage {
			chip.endBuffer(0x18)
		} else if chip.locks&block != 0 {
			chip.endBuffer(0x12)
		} else {
			for i, word := range chip.buffer[:chip.bufferCount] {
				f.program(chip, chip.bufferStart+4*uint32(i), 2, word)
			}
			chip.endBuffer(0)
		}
		return
	case 0x20:
		if command != 0xd0 {
			chip.status |= 0x30
		} else if !f.programVoltage {
			chip.status |= 0x28
		} else if chip.locks&block == 0 {
			f.erase(address)
		} else {
			chip.status |= 0x22
		}
		chip.mode = 0x70
		return
	case 0x60:
		switch command {
		case 0x01:
			if f.programVoltage {
				chip.locks |= block
			} else {
				chip.status |= 0x18
			}
		case 0xd0:
			if f.programVoltage {
				chip.locks = 0
			} else {
				chip.status |= 0x28
			}
		default:
			chip.status |= 0x30
		}
		chip.mode = 0x70
		return
	}

	switch command {
	case flashBufferCount:
		chip.mode = flashBufferCount
		chip.bufferBlock = address / ciscoFlashBlock
	case 0xff, 0x90, 0x70, 0x60, 0x40, 0x20:
		chip.mode = command
	case 0x10:
		chip.mode = 0x40
	case 0x50:
		chip.status = 0
	}
}

func (chip *ciscoFlashChip) endBuffer(status byte) {
	chip.status |= status
	chip.mode = 0x70
}

func (f *cisco2600Flash) resetCommands() {
	f.programVoltage = false
	for bank := range f.chips {
		for i := range f.chips[bank] {
			f.chips[bank][i].mode, f.chips[bank][i].status = 0, 0
		}
	}
}

func (f *cisco2600Flash) program(chip *ciscoFlashChip, address uint32, width int, value uint16) {
	index, offset := address/ciscoFlashPage, address%ciscoFlashPage
	page, ok := f.pages[index]
	if !ok {
		for i := range page {
			page[i] = 0xff
		}
	}
	for i := range width {
		data := byte(value >> (8 * (width - i - 1)))
		if data&^page[int(offset)+i] != 0 {
			chip.status |= 0x10
		}
		page[int(offset)+i] &= data
	}
	f.pages[index] = page
}

func (f *cisco2600Flash) erase(address uint32) {
	first := address / ciscoFlashBlock * (ciscoFlashBlock / ciscoFlashPage)
	end := first + ciscoFlashBlock/ciscoFlashPage
	for i := first; i < end; i++ {
		page, ok := f.pages[i]
		if !ok {
			continue
		}
		for at := address & 2; at < ciscoFlashPage; at += 4 {
			page[at], page[at+1] = 0xff, 0xff
		}
		f.pages[i] = page
	}
}
