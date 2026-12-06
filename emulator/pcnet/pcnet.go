// Package pcnet models the AMD Am79C970 PCnet-PCI Ethernet controller, the
// chip on the IBM PCI Ethernet Adapter (PCI ID 1022:2000). The board maps
// its 32-byte I/O window and supplies PCI bus-master cycles as a DMA
// function. Register values are the chip's little-endian quantities.
package pcnet

import (
	"encoding/binary"
	"hash/crc32"

	"github.com/tinyrange/trex/vmm/ethernet"
)

// DMA performs a PCI bus-master transfer at a 32-bit bus address.
type DMA func(address uint32, data []byte, write bool) error

// CSR0 bits.
const (
	csr0Init = 1 << 0
	csr0Strt = 1 << 1
	csr0Stop = 1 << 2
	csr0Tdmd = 1 << 3
	csr0Txon = 1 << 4
	csr0Rxon = 1 << 5
	csr0Iena = 1 << 6
	csr0Intr = 1 << 7
	csr0Idon = 1 << 8
	csr0Tint = 1 << 9
	csr0Rint = 1 << 10
	csr0Merr = 1 << 11
	csr0Miss = 1 << 12
	csr0Cerr = 1 << 13
	csr0Babl = 1 << 14
	csr0Err  = 1 << 15
	// Interrupt sources that CSR3 can mask, with their mask bits.
	csr0Events = csr0Idon | csr0Tint | csr0Rint | csr0Merr | csr0Miss | csr0Babl
)

// Descriptor status bits as they appear in the 16-bit word holding them.
const (
	own     = 0x8000
	descErr = 0x4000
	stp     = 0x0200
	enp     = 0x0100
	// Receive and transmit buffer errors.
	rxBuff = 0x0400
	txMore = 0x1000
	// Receive address-match flags on the 32-bit descriptors.
	rxPhysical  = 0x0040
	rxLogical   = 0x0020
	rxBroadcast = 0x0010
)

// PartID is the Am79C970 part number reported in CSR88/CSR89.
const PartID = 0x2430

const (
	partPCI2    = 0x2621
	partFast    = 0x2623
	csr5Suspend = 1
)

// Controller is one PCnet-PCI chip.
type Controller struct {
	dma      DMA
	frameDMA DMA
	port     ethernet.Endpoint
	prom     [16]byte
	partID   uint32

	dwio bool
	rap  uint32
	csr  [128]uint16
	bcr  [35]uint16
	phy  miiPHY

	mode  uint16
	padr  [6]byte
	ladrf [8]byte
	rdra  uint32
	tdra  uint32
	rlen  uint32
	tlen  uint32
	rx    uint32 // index of the next receive descriptor
	tx    uint32

	Transmitted, Received, Missed uint64
}

// New returns a controller whose address PROM holds mac.
func New(mac [6]byte, dma DMA, port ethernet.Endpoint) *Controller {
	return newController(mac, dma, port, PartID)
}

// NewFast models the Am79C971 PCnet-FAST. If supplied, swappedDMA performs
// FIFO transfers with CSR3[BSWP] set using the board's big-endian wiring.
func NewFast(mac [6]byte, dma, swappedDMA DMA, port ethernet.Endpoint) *Controller {
	c := newController(mac, dma, port, partFast)
	c.frameDMA = swappedDMA
	return c
}

// NewPCI2 models the Am79C970A PCnet-PCI II 10 Mbps controller.
func NewPCI2(mac [6]byte, dma, swappedDMA DMA, port ethernet.Endpoint) *Controller {
	c := newController(mac, dma, port, partPCI2)
	c.frameDMA = swappedDMA
	return c
}

// Connect attaches a link without resetting the controller registers or rings.
func (c *Controller) Connect(port ethernet.Endpoint) { c.port = port }

func newController(mac [6]byte, dma DMA, port ethernet.Endpoint, partID uint32) *Controller {
	c := &Controller{dma: dma, port: port, partID: partID}
	copy(c.prom[:], mac[:])
	c.prom[14], c.prom[15] = 'W', 'W'
	c.Reset()
	return c
}

// Reset is the hardware reset.
func (c *Controller) Reset() {
	c.dwio, c.rap = false, 0
	c.csr = [128]uint16{}
	c.csr[0] = csr0Stop
	c.csr[3] = 0
	c.csr[4] = 0x0115
	c.csr[88] = uint16(c.partID<<12&0xffff) | 0x003
	c.csr[89] = uint16(c.partID >> 4)
	c.bcr = [35]uint16{}
	c.phy.reset()
	c.bcr[2] = 0x0002 // ASEL
	c.bcr[18] = 0x9001
	c.bcr[20] = 0
	c.rx, c.tx = 0, 0
}

func (c *Controller) resetPort() {
	if c.partID == PartID {
		c.Reset()
		return
	}
	// PCnet-FAST S_RESET leaves the bus control registers, including DWIO
	// and the descriptor format, and the PHY state intact.
	c.rap = 0
	if c.partID == partPCI2 {
		c.dwio = false
	}
	c.csr[0], c.csr[3], c.csr[4], c.csr[15] = csr0Stop, 0, 0x0115, 0
	c.csr[5] = 0
	c.csr[80], c.csr[100], c.csr[124] = 0, 0, 0
	c.mode = 0
	c.rx, c.tx = 0, 0
}

// Interrupt reports INTA.
func (c *Controller) Interrupt() bool {
	return c.csr[0]&csr0Intr != 0 && c.csr[0]&csr0Iena != 0
}

func (c *Controller) updateInterrupt() {
	events := c.csr[0] & csr0Events
	events &^= c.csr[3] & (csr0Idon | csr0Tint | csr0Rint | csr0Merr | csr0Miss | csr0Babl)
	if events != 0 {
		c.csr[0] |= csr0Intr
	} else {
		c.csr[0] &^= csr0Intr
	}
	if c.csr[0]&(csr0Babl|csr0Cerr|csr0Miss|csr0Merr) != 0 {
		c.csr[0] |= csr0Err
	} else {
		c.csr[0] &^= csr0Err
	}
}

func (c *Controller) swstyle() uint16 { return c.bcr[20] & 0xff }

func (c *Controller) wide() bool { return c.swstyle() != 0 }

// Read returns the value of an access of size bytes at offset within the
// I/O window.
func (c *Controller) Read(offset uint32, size int) uint32 {
	if offset < 16 {
		var v uint32
		for i := 0; i < size && int(offset)+i < 16; i++ {
			v |= uint32(c.prom[int(offset)+i]) << (8 * i)
		}
		return v
	}
	rdp, rap, reset, bdp := uint32(0x10), uint32(0x12), uint32(0x14), uint32(0x16)
	if c.dwio {
		rap, reset, bdp = 0x14, 0x18, 0x1c
	}
	switch offset {
	case rdp:
		if size == 4 && c.dwio && c.rap == 88 && c.partID != PartID {
			return uint32(c.csr[88]) | uint32(c.csr[89])<<16
		}
		return uint32(c.readCSR(c.rap))
	case rap:
		return c.rap
	case reset:
		c.resetPort()
		return 0
	case bdp:
		return uint32(c.readBCR(c.rap))
	}
	return 0
}

// Write performs an access of size bytes at offset within the I/O window.
func (c *Controller) Write(offset uint32, size int, value uint32) {
	if offset == 0x10 && size == 4 {
		c.dwio = true // a doubleword write to RDP selects 32-bit I/O
	}
	rdp, rap, reset, bdp := uint32(0x10), uint32(0x12), uint32(0x14), uint32(0x16)
	if c.dwio {
		rap, reset, bdp = 0x14, 0x18, 0x1c
	}
	switch offset {
	case rdp:
		c.writeCSR(c.rap, uint16(value))
	case rap:
		c.rap = value & 0x7f
	case reset:
		if c.partID == PartID {
			c.Reset()
		}
	case bdp:
		c.writeBCR(c.rap, uint16(value))
	}
}

func (c *Controller) readCSR(r uint32) uint16 {
	switch r {
	case 8, 9, 10, 11:
		return binary.LittleEndian.Uint16(c.ladrf[(r-8)*2:])
	case 12, 13, 14:
		return binary.LittleEndian.Uint16(c.padr[(r-12)*2:])
	case 58:
		return c.bcr[20]
	}
	return c.csr[r&127]
}

func (c *Controller) readBCR(r uint32) uint16 {
	if c.partID == partFast && r == 34 {
		return c.phy.read(c.bcr[33], c.port != nil)
	}
	if r < 32 || c.partID == partFast && r < uint32(len(c.bcr)) {
		return c.bcr[r]
	}
	return 0
}

func (c *Controller) writeBCR(r uint32, v uint16) {
	switch r {
	case 2, 18, 19, 22, 23, 25, 26, 27:
		c.bcr[r] = v
	case 32, 33:
		if c.partID == partFast {
			c.bcr[r] = v
		}
	case 34:
		if c.partID == partFast {
			c.phy.write(c.bcr[33], v)
		}
	case 20:
		c.setStyle(v)
	}
}

func (c *Controller) setStyle(v uint16) {
	style := v & 0xff
	v &= 0x00ff
	if style == 2 || style == 3 {
		v |= 0x0100 // SSIZE32
	}
	c.bcr[20] = v
}

func (c *Controller) writeCSR(r uint32, v uint16) {
	stopped := c.csr[0]&csr0Stop != 0
	suspended := c.csr[5]&csr5Suspend != 0
	switch r {
	case 0:
		c.writeCSR0(v)
		return
	case 58:
		if stopped {
			c.setStyle(v)
		}
		return
	case 5:
		if stopped {
			v &^= csr5Suspend
		}
		c.csr[5] = v
		return
	case 8, 9, 10, 11:
		if stopped || suspended {
			binary.LittleEndian.PutUint16(c.ladrf[(r-8)*2:], v)
		}
		return
	case 12, 13, 14:
		if stopped || suspended {
			binary.LittleEndian.PutUint16(c.padr[(r-12)*2:], v)
		}
		return
	case 15:
		if stopped || suspended {
			c.mode, c.csr[15] = v, v
		}
		return
	case 1, 2, 3, 4, 76, 78, 80, 82, 100, 112, 114, 122, 124:
		if r != 3 && r != 4 && r != 80 && r != 100 && r != 122 && !stopped {
			return
		}
		c.csr[r] = v
		if r == 3 {
			c.updateInterrupt()
		}
		return
	}
	if r < 128 && stopped {
		c.csr[r] = v
	}
}

func (c *Controller) writeCSR0(v uint16) {
	c.csr[0] &^= v & (csr0Babl | csr0Cerr | csr0Miss | csr0Merr | csr0Rint | csr0Tint | csr0Idon)
	c.csr[0] = c.csr[0]&^csr0Iena | v&csr0Iena
	switch {
	case v&csr0Stop != 0:
		c.csr[5] &^= csr5Suspend
		c.csr[0] = c.csr[0]&^(csr0Txon|csr0Rxon|csr0Strt|csr0Init|csr0Tdmd) | csr0Stop
		c.csr[0] &^= csr0Idon | csr0Tint | csr0Rint | csr0Merr | csr0Miss | csr0Babl | csr0Cerr
	default:
		if v&csr0Init != 0 && c.csr[0]&csr0Init == 0 {
			c.initialise()
		}
		if v&csr0Strt != 0 && c.csr[0]&csr0Strt == 0 {
			c.csr[0] = c.csr[0]&^csr0Stop | csr0Strt
			if c.mode&0x0002 == 0 {
				c.csr[0] |= csr0Txon
			}
			if c.mode&0x0001 == 0 {
				c.csr[0] |= csr0Rxon
			}
		}
		if v&csr0Tdmd != 0 && c.csr[0]&csr0Txon != 0 && c.csr[5]&csr5Suspend == 0 {
			c.transmit()
		}
	}
	c.updateInterrupt()
}

// initialise reads the initialisation block named by CSR1/CSR2.
func (c *Controller) initialise() {
	address := uint32(c.csr[1]) | uint32(c.csr[2])<<16
	c.csr[0] = c.csr[0]&^csr0Stop | csr0Init
	if c.wide() {
		var b [28]byte
		if c.dma(address, b[:], false) != nil {
			c.memoryError()
			return
		}
		c.mode = binary.LittleEndian.Uint16(b[0:])
		c.rlen = 1 << min(9, uint32(b[2]>>4))
		c.tlen = 1 << min(9, uint32(b[3]>>4))
		copy(c.padr[:], b[4:10])
		copy(c.ladrf[:], b[12:20])
		c.rdra = binary.LittleEndian.Uint32(b[20:])
		c.tdra = binary.LittleEndian.Uint32(b[24:])
	} else {
		var b [24]byte
		if c.dma(address, b[:], false) != nil {
			c.memoryError()
			return
		}
		c.mode = binary.LittleEndian.Uint16(b[0:])
		copy(c.padr[:], b[2:8])
		copy(c.ladrf[:], b[8:16])
		rd := binary.LittleEndian.Uint32(b[16:])
		td := binary.LittleEndian.Uint32(b[20:])
		c.rdra, c.rlen = rd&0xffffff, 1<<min(7, rd>>29)
		c.tdra, c.tlen = td&0xffffff, 1<<min(7, td>>29)
		// The 16-bit style extends 24-bit addresses with CSR2's upper byte.
		high := uint32(c.csr[2]&0xff00) << 16
		c.rdra |= high
		c.tdra |= high
	}
	c.csr[15] = c.mode
	c.rx, c.tx = 0, 0
	c.csr[0] |= csr0Idon
}

func (c *Controller) memoryError() {
	c.csr[0] |= csr0Merr
	c.csr[0] = c.csr[0]&^(csr0Txon|csr0Rxon) | csr0Stop
}

// descriptor is a ring entry in the chip's own layout.
type descriptor struct {
	address uint32
	status  uint16 // OWN, ERR, ... STP, ENP
	length  int    // buffer byte count (positive)
	message int    // received message byte count
}

func (c *Controller) entrySize() uint32 {
	if c.wide() {
		return 16
	}
	return 8
}

func (c *Controller) load(base uint32) (descriptor, error) {
	var b [16]byte
	if err := c.dma(base, b[:c.entrySize()], false); err != nil {
		return descriptor{}, err
	}
	le := binary.LittleEndian
	var d descriptor
	switch c.swstyle() {
	case 0, 1:
		d.address = uint32(le.Uint16(b[0:])) | uint32(b[2])<<16 | uint32(c.csr[2]&0xff00)<<16
		d.status = uint16(b[3]) << 8
		d.length = int(-int16(le.Uint16(b[4:])|0xf000)) & 0xfff
		d.message = int(le.Uint16(b[6:]) & 0xfff)
	case 3:
		d.message = int(le.Uint32(b[0:]) & 0xfff)
		d.status = uint16(le.Uint32(b[4:]) >> 16)
		d.length = int(-int16(uint16(le.Uint32(b[4:]))|0xf000)) & 0xfff
		d.address = le.Uint32(b[8:])
	default:
		d.address = le.Uint32(b[0:])
		d.status = uint16(le.Uint32(b[4:]) >> 16)
		d.length = int(-int16(uint16(le.Uint32(b[4:]))|0xf000)) & 0xfff
		d.message = int(le.Uint32(b[8:]) & 0xfff)
	}
	if d.length == 0 {
		d.length = 4096
	}
	return d, nil
}

// store writes back the status word and, for receive, the message count.
func (c *Controller) store(base uint32, d descriptor, receive bool) error {
	le := binary.LittleEndian
	var status, count []byte
	var statusAt, countAt uint32
	switch c.swstyle() {
	case 0, 1:
		status, statusAt = []byte{byte(d.status >> 8)}, 3
		count, countAt = le.AppendUint16(nil, uint16(d.message)), 6
	case 3:
		status, statusAt = le.AppendUint16(nil, d.status), 6
		count, countAt = le.AppendUint32(nil, uint32(d.message)), 0
	default:
		status, statusAt = le.AppendUint16(nil, d.status), 6
		count, countAt = le.AppendUint32(nil, uint32(d.message)), 8
	}
	if receive {
		if err := c.dma(base+countAt, count, true); err != nil {
			return err
		}
	} else if c.swstyle() >= 2 {
		// TMD2 holds transmit errors; a clean transmission clears them.
		at := uint32(8)
		if c.swstyle() == 3 {
			at = 0
		}
		if err := c.dma(base+at, make([]byte, 4), true); err != nil {
			return err
		}
	}
	// The status (and OWN) goes last, as the chip releases the entry.
	return c.dma(base+statusAt, status, true)
}

// transmit sends every complete frame the host owns on the ring.
func (c *Controller) transmit() {
	for frames := 0; frames < int(c.tlen); frames++ {
		var frame []byte
		index := c.tx
		var entries []uint32
		for {
			base := c.tdra + (index%c.tlen)*c.entrySize()
			d, err := c.load(base)
			if err != nil {
				c.memoryError()
				return
			}
			if d.status&own == 0 {
				return // nothing more to send, or a chained frame is incomplete
			}
			if len(entries) == 0 && d.status&stp == 0 {
				// Skip a stray continuation entry.
				d.status &^= own
				_ = c.store(base, d, false)
				index++
				c.tx = index % c.tlen
				continue
			}
			buf := make([]byte, d.length)
			if err := c.transferFrame(d.address, buf, false); err != nil {
				c.memoryError()
				return
			}
			frame = append(frame, buf...)
			entries = append(entries, base)
			index++
			if d.status&enp != 0 || len(entries) >= int(c.tlen) {
				break
			}
		}
		if len(frame) < 60 {
			frame = append(frame, make([]byte, 60-len(frame))...)
		}
		if c.mode&0x0002 == 0 && c.port != nil && len(frame) <= ethernet.MaxFrame {
			if c.port.Send(frame) == nil {
				c.Transmitted++
			}
		}
		for _, base := range entries {
			d, err := c.load(base)
			if err != nil {
				c.memoryError()
				return
			}
			d.status &^= own | descErr | txMore
			if err := c.store(base, d, false); err != nil {
				c.memoryError()
				return
			}
		}
		c.tx = index % c.tlen
		c.csr[0] |= csr0Tint
		c.updateInterrupt()
	}
}

// Poll delivers frames waiting on the port and services the transmit ring,
// as the chip's own polling timer would.
func (c *Controller) Poll() error {
	if c.csr[5]&csr5Suspend != 0 {
		return nil
	}
	if c.csr[0]&csr0Txon != 0 && c.csr[4]&0x1000 == 0 {
		c.transmit()
	}
	if c.port == nil || c.csr[0]&csr0Rxon == 0 {
		return nil
	}
	for i := 0; i < 16; i++ {
		frame := c.port.Receive()
		if frame == nil {
			break
		}
		if len(frame) < 14 {
			continue
		}
		match := c.addressMatch([6]byte(frame[:6]))
		if match == 0 && c.mode&0x8000 == 0 { // PROM
			continue
		}
		if len(frame) < 60 {
			frame = append(frame[:len(frame):len(frame)], make([]byte, 60-len(frame))...)
		}
		c.receive(frame, match)
	}
	return nil
}

func (c *Controller) transferFrame(address uint32, data []byte, write bool) error {
	if c.frameDMA != nil && c.csr[3]&4 != 0 {
		return c.frameDMA(address, data, write)
	}
	return c.dma(address, data, write)
}

func (c *Controller) addressMatch(dest [6]byte) uint16 {
	if dest[0]&1 == 0 {
		if dest == c.padr && c.mode&0x2000 == 0 { // DRCVPA
			return rxPhysical
		}
		return 0
	}
	if dest == ([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) && c.mode&0x4000 == 0 { // DRCVBC
		return rxBroadcast
	}
	// The filter is indexed by the top six bits of the uncomplemented,
	// LSB-first CRC of the destination address.
	index := ^crc32.ChecksumIEEE(dest[:]) >> 26
	if c.ladrf[index>>3]&(1<<(index&7)) != 0 {
		return rxLogical
	}
	return 0
}

// receive stores one frame across the host's receive descriptors. The
// message count includes the four-byte FCS, which the chip writes too.
func (c *Controller) receive(frame []byte, match uint16) {
	data := append(frame[:len(frame):len(frame)], make([]byte, 4)...)
	binary.LittleEndian.PutUint32(data[len(frame):], crc32.ChecksumIEEE(frame))
	first := c.rx
	base := c.rdra + (first%c.rlen)*c.entrySize()
	d, e := c.load(base)
	if e != nil {
		c.memoryError()
		c.updateInterrupt()
		return
	}
	if d.status&own == 0 {
		c.Missed++
		c.csr[0] |= csr0Miss
		c.updateInterrupt()
		return
	}
	type filled struct {
		base uint32
		d    descriptor
	}
	var used []filled
	index := first
	for len(data) > 0 {
		base := c.rdra + (index%c.rlen)*c.entrySize()
		d, e := c.load(base)
		if e != nil {
			c.memoryError()
			c.updateInterrupt()
			return
		}
		if d.status&own == 0 {
			break // out of buffers
		}
		n := min(len(data), d.length)
		if e := c.transferFrame(d.address, data[:n], true); e != nil {
			c.memoryError()
			c.updateInterrupt()
			return
		}
		data = data[n:]
		used = append(used, filled{base, d})
		index++
		if len(used) >= int(c.rlen) {
			break
		}
	}
	for i := range used {
		d := &used[i].d
		d.status &^= own | descErr | stp | enp | rxBuff | rxPhysical | rxLogical | rxBroadcast
		if i == 0 {
			d.status |= stp
		}
		d.message = 0
	}
	lastEntry := &used[len(used)-1].d
	if len(data) == 0 {
		lastEntry.status |= enp | match
		lastEntry.message = len(frame) + 4
		c.Received++
	} else {
		lastEntry.status |= descErr | rxBuff
		c.Missed++
	}
	// Release the later entries first, so the host sees a complete frame
	// when it finds the first one.
	for i := len(used) - 1; i >= 0; i-- {
		if e := c.store(used[i].base, used[i].d, true); e != nil {
			c.memoryError()
			c.updateInterrupt()
			return
		}
	}
	c.rx = index % c.rlen
	c.csr[0] |= csr0Rint
	c.updateInterrupt()
}
