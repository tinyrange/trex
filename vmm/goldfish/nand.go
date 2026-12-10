package goldfish

import (
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/storage"
)

// NANDGeometry gives the data and spare bytes per page and the number of pages
// per erase block. The Goldfish registers address the packed data and spare bytes.
type NANDGeometry struct {
	PageSize, SpareSize, PagesPerBlock uint32
}

func (g NANDGeometry) blockSize() (uint32, error) {
	if g.PageSize == 0 || g.PagesPerBlock == 0 ||
		g.SpareSize > math.MaxUint32-g.PageSize ||
		g.PagesPerBlock > math.MaxUint32/(g.PageSize+g.SpareSize) {
		return 0, fmt.Errorf("goldfish NAND: invalid page geometry")
	}
	return (g.PageSize + g.SpareSize) * g.PagesPerBlock, nil
}

type nandImage struct {
	factory storage.Reader
	size    int64
}

func (r nandImage) Size() int64 { return r.size }
func (r nandImage) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, block.ErrOutOfRange
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-off))
	seed := 0
	if r.factory != nil && off < r.factory.Size() {
		seed = int(min(int64(n), r.factory.Size()-off))
		if got, err := block.ReadFullAt(r.factory, p[:seed], off); err != nil {
			return got, err
		}
	}
	for i := seed; i < n; i++ {
		p[i] = 0xff
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// NANDImage places a packed factory image at the start of an erased volume.
// Capacity is the number of data bytes, excluding spare area. The source may
// be nil for an entirely erased bank and remains borrowed for subsequent reads.
func NANDImage(factory storage.Reader, capacity int64, geometry NANDGeometry) (storage.Reader, error) {
	erase, err := geometry.blockSize()
	if err != nil {
		return nil, err
	}
	dataPerBlock := int64(geometry.PageSize) * int64(geometry.PagesPerBlock)
	if capacity <= 0 || capacity%dataPerBlock != 0 || capacity/dataPerBlock > math.MaxInt64/int64(erase) {
		return nil, fmt.Errorf("goldfish NAND: capacity must fit an integral number of erase blocks")
	}
	size := capacity / dataPerBlock * int64(erase)
	if factory != nil && (factory.Size() < 0 || factory.Size() > size ||
		factory.Size()%int64(geometry.PageSize+geometry.SpareSize) != 0) {
		return nil, fmt.Errorf("goldfish NAND: factory payload must fit complete packed pages")
	}
	return nandImage{factory: factory, size: size}, nil
}

// NANDBank binds a named MTD bank to packed pages. A writable bank ordinarily
// uses a private block overlay over NANDImage.
type NANDBank struct {
	Name     string
	Geometry NANDGeometry
	Device   block.Device
}

// NAND models the Goldfish v1 register protocol. DMA addresses are guest
// virtual addresses in this revision. DMA must validate the whole range
// before copying, and writes to guest memory use write=true.
type NAND struct {
	banks  []NANDBank
	dma    func(address uint32, p []byte, write bool) error
	bank   uint32
	data   uint32
	addr   uint64
	length uint32
	result uint32
	buffer [64 << 10]byte
}

const NANDRegisterSize = 0x1000

const (
	nandVersion     = 0x00
	nandCount       = 0x04
	nandBank        = 0x08
	nandFlags       = 0x10
	nandNameLength  = 0x14
	nandPageSize    = 0x18
	nandSpareSize   = 0x1c
	nandEraseSize   = 0x20
	nandSizeLow     = 0x28
	nandSizeHigh    = 0x2c
	nandResult      = 0x40
	nandCommand     = 0x44
	nandData        = 0x48
	nandLength      = 0x4c
	nandAddressLow  = 0x50
	nandAddressHigh = 0x54
)

const (
	nandGetName = iota
	nandRead
	nandWrite
	nandErase
	nandGetBad
	nandSetBad
)

func NewNAND(banks []NANDBank, dma func(uint32, []byte, bool) error) (*NAND, error) {
	if len(banks) == 0 || uint64(len(banks)) > math.MaxUint32 || dma == nil {
		return nil, fmt.Errorf("goldfish NAND: banks and a DMA function are required")
	}
	names := make(map[string]bool, len(banks))
	for _, bank := range banks {
		erase, err := bank.Geometry.blockSize()
		if err != nil {
			return nil, err
		}
		if bank.Name == "" || len(bank.Name) > 255 || strings.IndexByte(bank.Name, 0) >= 0 || names[bank.Name] ||
			bank.Device == nil || bank.Device.Geometry().Size <= 0 || bank.Device.Geometry().Size%int64(erase) != 0 {
			return nil, fmt.Errorf("goldfish NAND: invalid bank %q", bank.Name)
		}
		if bank.Device.Capabilities().Writable {
			if _, ok := bank.Device.(block.Writer); !ok {
				return nil, fmt.Errorf("goldfish NAND: bank %q lacks a block writer", bank.Name)
			}
		}
		names[bank.Name] = true
	}
	return &NAND{banks: append([]NANDBank(nil), banks...), dma: dma}, nil
}

func (n *NAND) Read(offset uint64, width int) (uint64, error) {
	if width != 4 || offset%4 != 0 || offset >= NANDRegisterSize {
		return 0, fmt.Errorf("goldfish NAND: invalid register read at %#x (%d bytes)", offset, width)
	}
	switch offset {
	case nandVersion:
		return 1, nil
	case nandCount:
		return uint64(len(n.banks)), nil
	case nandResult:
		return uint64(n.result), nil
	}
	if n.bank >= uint32(len(n.banks)) {
		return 0, nil
	}
	bank := n.banks[n.bank]
	switch offset {
	case nandFlags:
		if !bank.Device.Capabilities().Writable {
			return 1, nil
		}
	case nandNameLength:
		return uint64(len(bank.Name)), nil
	case nandPageSize:
		return uint64(bank.Geometry.PageSize), nil
	case nandSpareSize:
		return uint64(bank.Geometry.SpareSize), nil
	case nandEraseSize:
		size, _ := bank.Geometry.blockSize()
		return uint64(size), nil
	case nandSizeLow:
		return uint64(uint32(bank.Device.Geometry().Size)), nil
	case nandSizeHigh:
		return uint64(bank.Device.Geometry().Size) >> 32, nil
	}
	return 0, nil
}

func (n *NAND) Write(offset uint64, width int, value uint64) error {
	if width != 4 || offset%4 != 0 || offset >= NANDRegisterSize {
		return fmt.Errorf("goldfish NAND: invalid register write at %#x (%d bytes)", offset, width)
	}
	word := uint32(value)
	switch offset {
	case nandBank:
		n.bank = word
	case nandData:
		n.data = word
	case nandLength:
		n.length = word
	case nandAddressLow:
		n.addr = n.addr&0xffffffff00000000 | uint64(word)
	case nandAddressHigh:
		n.addr = n.addr&0xffffffff | uint64(word)<<32
	case nandCommand:
		n.result = 0
		return n.command(word)
	}
	return nil
}

func (n *NAND) command(command uint32) error {
	if n.bank >= uint32(len(n.banks)) {
		return nil
	}
	bank := n.banks[n.bank]
	if command == nandGetName {
		name := []byte(bank.Name)[:min(uint32(len(bank.Name)), n.length)]
		if uint64(n.data)+uint64(len(name)) <= 1<<32 && len(name) != 0 {
			if err := n.dma(n.data, name, true); err != nil {
				return err
			}
			n.result = uint32(len(name))
		}
		return nil
	}
	if command == nandGetBad || command == nandSetBad || command > nandErase {
		return nil
	}
	if command != nandRead && !bank.Device.Capabilities().Writable {
		return nil
	}
	size := uint64(bank.Device.Geometry().Size)
	if n.addr >= size {
		return nil
	}
	length := min(uint64(n.length), size-n.addr)
	if command != nandErase && uint64(n.data)+length > 1<<32 {
		return nil
	}
	if command == nandErase {
		for i := range n.buffer {
			n.buffer[i] = 0xff
		}
	}
	for uint64(n.result) < length {
		cursor := n.result
		buf := n.buffer[:min(uint64(len(n.buffer)), length-uint64(cursor))]
		offset := int64(n.addr + uint64(cursor))
		if command == nandRead {
			if _, err := block.ReadFullAt(bank.Device, buf, offset); err != nil {
				return err
			}
			if err := n.dma(n.data+cursor, buf, true); err != nil {
				return err
			}
			n.result += uint32(len(buf))
			continue
		}
		if command == nandWrite {
			if err := n.dma(n.data+cursor, buf, false); err != nil {
				return err
			}
		}
		written, err := bank.Device.(block.Writer).WriteAt(buf, offset)
		n.result += uint32(written)
		if err != nil {
			return err
		}
		if written != len(buf) {
			return io.ErrShortWrite
		}
	}
	return nil
}
