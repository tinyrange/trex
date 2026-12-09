package macii

import (
	"fmt"
	"image"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	videoROMSize  = 4096
	videoROMStart = 0x100000 - 4*videoROMSize
	videoRAMSize  = 512 << 10
)

// videoCard models the Apple Macintosh II Video Card with 512 KiB VRAM,
// the 342-0008-A declaration ROM and its Bt453 palette.
type videoCard struct {
	rom              [videoROMSize]byte
	vram             [videoRAMSize]byte
	timing           [16]byte
	palette          [256][3]byte
	index, component uint8
	blankTicks       uint32
	irq, vblEnabled  bool
}

func newVideoCard(rom storage.Reader) (*videoCard, error) {
	if rom.Size() != videoROMSize {
		return nil, fmt.Errorf("macii: expected a 4 KiB Macintosh II video declaration ROM")
	}
	card := &videoCard{}
	if _, err := io.ReadFull(io.NewSectionReader(rom, 0, rom.Size()), card.rom[:]); err != nil {
		return nil, err
	}
	if card.rom[0] != 0x1e || card.rom[1] != 0xff {
		return nil, fmt.Errorf("macii: expected an inverted, reversed lane-0 video ROM")
	}
	return card, nil
}

func (v *videoCard) reset() {
	v.irq, v.vblEnabled, v.blankTicks = false, false, 0
	v.timing[15] = 0
}

func (v *videoCard) nextColor() {
	v.component++
	if v.component == 3 {
		v.component = 0
		v.index++
	}
}

func (v *videoCard) read(offset uint64) byte {
	switch {
	case offset < videoRAMSize:
		return ^v.vram[offset]
	case offset >= videoROMStart && offset&3 == 0:
		return ^v.rom[videoROMSize-1-(offset-videoROMStart)/4]
	case offset >= 0x90000 && offset < 0x90020 && offset&3 == 0:
		switch (offset >> 2) & 3 {
		case 1, 3:
			return ^v.index
		case 2:
			color := v.palette[v.index][v.component]
			v.nextColor()
			return ^color
		}
	case offset >= 0xd0000 && offset < 0xe0000 && offset&3 == 3:
		if v.blankTicks >= 47000 {
			return 0
		}
	}
	return 0xff
}

func (v *videoCard) write(offset uint64, data []byte) {
	switch {
	case offset < videoRAMSize:
		for i, value := range data {
			v.vram[offset+uint64(i)] = ^value
		}
	case offset < 0x90000:
		reg := (offset >> 2) & 15
		v.timing[reg] = ^data[len(data)-1]
	case offset < 0x90020 && offset&3 == 0:
		switch (offset >> 2) & 3 {
		case 1, 3:
			v.index, v.component = ^data[0], 0
		case 2:
			v.palette[v.index][v.component] = ^data[0]
			v.nextColor()
		}
	case offset >= 0xa0000 && offset < 0xb0000:
		v.vblEnabled = offset&4 == 0
		if v.vblEnabled {
			v.irq = false
		}
	}
}

func (v *videoCard) tick() {
	v.blankTicks++
	if v.blankTicks == 47000 && v.vblEnabled {
		v.irq = true
	}
	if v.blankTicks == 52000 {
		v.blankTicks = 0
	}
}

func (v *videoCard) framebuffer() (*image.RGBA, error) {
	mode := int(v.timing[15]>>4) & 3
	bits := 1 << mode
	halfline := int(v.timing[12]) | int(v.timing[11]&0x80)<<1
	pixels := int(v.timing[14])*4 | int(v.timing[13]>>6)
	width := (halfline + pixels + 4) * (16 >> mode)
	height := (int(v.timing[6])*8 + int(v.timing[5]>>5) + 1) / 2
	stride := 128 << mode
	const start = 0x20
	if width <= 0 || height <= 0 || width*bits > stride*8 || start+(height-1)*stride+(width*bits+7)/8 > len(v.vram) {
		return nil, fmt.Errorf("macii: video timing is not configured")
	}
	frame := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			packed := v.vram[start+y*stride+x*bits/8]
			index := (packed << (x * bits & 7)) & (0xff << (8 - bits))
			c := v.palette[index]
			at := y*frame.Stride + x*4
			frame.Pix[at], frame.Pix[at+1], frame.Pix[at+2], frame.Pix[at+3] = c[0], c[1], c[2], 255
		}
	}
	return frame, nil
}
