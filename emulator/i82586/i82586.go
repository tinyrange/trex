// Package i82586 models the Intel 82586 Ethernet LAN coprocessor as used by
// Sun workstations (SunOS ie). The chip addresses a 24-bit system bus; the
// board supplies that bus as a DMA function. Structures in memory are
// little-endian 16-bit words, as the 82586 defines them.
package i82586

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/vmm/ethernet"
)

// SCPAddress is where the chip reads its System Configuration Pointer after
// reset.
const SCPAddress = 0xfffff6

// SCB status and command bits.
const (
	statusCX  = 0x8000 // a command with its I bit completed
	statusFR  = 0x4000 // a frame was received
	statusCNA = 0x2000 // the command unit left the active state
	statusRNR = 0x1000 // the receive unit left the ready state

	cuIdle      = 0 << 8
	cuSuspended = 1 << 8
	cuActive    = 2 << 8
	ruIdle      = 0 << 4
	ruSuspended = 1 << 4
	ruNoRes     = 2 << 4
	ruReady     = 4 << 4

	cbComplete = 0x8000
	cbBusy     = 0x4000
	cbOK       = 0x2000
	cbEL       = 0x8000
	cbSuspend  = 0x4000
	cbInt      = 0x2000

	rbdEOF    = 0x8000
	rbdFilled = 0x4000
	rbdEL     = 0x8000

	null = 0xffff
)

// DMA reads or writes chip memory at a 24-bit system bus address.
type DMA func(address uint32, data []byte, write bool) error

// Controller is one 82586.
type Controller struct {
	dma       DMA
	port      ethernet.Endpoint
	scb       uint32 // absolute SCB address
	base      uint32 // 24-bit base for 16-bit offsets
	status    uint16
	ready     bool // initialised by a channel attention after reset
	rfa       uint16
	nextRBD   uint16 // the free buffer descriptor the next frame starts in
	ia        [6]byte
	multicast [][6]byte
	promisc   bool
	inBuffer  bool // AL-LOC: the address and length fields travel in the data buffers
	interrupt bool
	// Statistics for inspection.
	Transmitted, Received, Dropped uint64
}

// New returns a controller in reset. port may be nil for an unconnected chip.
func New(dma DMA, port ethernet.Endpoint) *Controller {
	return &Controller{dma: dma, port: port}
}

// Reset holds the chip in reset; the next channel attention initialises it.
func (c *Controller) Reset() {
	c.ready, c.status, c.interrupt, c.rfa = false, 0, false, null
	c.inBuffer, c.promisc = false, false // the default configuration
}

// Interrupt reports the chip's INT output.
func (c *Controller) Interrupt() bool { return c.interrupt }

func (c *Controller) read16(address uint32) (uint16, error) {
	var b [2]byte
	if err := c.dma(address&0xffffff, b[:], false); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b[:]), nil
}

func (c *Controller) write16(address uint32, v uint16) error {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return c.dma(address&0xffffff, b[:], true)
}

func (c *Controller) read24(address uint32) (uint32, error) {
	var b [4]byte
	if err := c.dma(address&0xffffff, b[:], false); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]) & 0xffffff, nil
}

func (c *Controller) offset(o uint16) uint32 { return (c.base + uint32(o)) & 0xffffff }

// Attention is the channel attention signal.
func (c *Controller) Attention() error {
	if !c.ready {
		return c.initialise()
	}
	command, err := c.read16(c.scb + 2)
	if err != nil {
		return err
	}
	// Acknowledged events leave the status word; the chip clears the
	// command word once it has accepted it.
	c.status &^= command & 0xf000
	if err := c.write16(c.scb+2, 0); err != nil {
		return err
	}
	if command&0x0080 != 0 { // software reset
		c.Reset()
		return c.initialise()
	}
	switch command >> 4 & 7 {
	case 1: // start
		rfa, err := c.read16(c.scb + 6)
		if err != nil {
			return err
		}
		c.rfa, c.nextRBD = rfa, null
		if rfa != null {
			if c.nextRBD, err = c.read16(c.offset(rfa) + 6); err != nil {
				return err
			}
		}
		c.status = c.status&^0x70 | ruReady
	case 2: // resume
		if c.status&0x70 == ruSuspended {
			c.status = c.status&^0x70 | ruReady
		}
	case 3: // suspend
		c.status = c.status&^0x70 | ruSuspended
	case 4: // abort
		c.status = c.status&^0x70 | ruIdle
	}
	switch command >> 8 & 7 {
	case 1, 2: // start or resume the command list
		list, err := c.read16(c.scb + 4)
		if err != nil {
			return err
		}
		if err := c.runCommands(list); err != nil {
			return err
		}
	case 3:
		c.status = c.status&^0x700 | cuSuspended
	case 4:
		c.status = c.status&^0x700 | cuIdle
	}
	c.interrupt = c.status&0xf000 != 0
	return c.write16(c.scb, c.status)
}

// initialise reads the SCP and ISCP, releases ISCP busy and reports the
// command unit not active, as the chip does after reset.
func (c *Controller) initialise() error {
	iscp, err := c.read24(SCPAddress + 6)
	if err != nil {
		return err
	}
	offset, err := c.read16(iscp + 2)
	if err != nil {
		return err
	}
	c.base, err = c.read24(iscp + 4)
	if err != nil {
		return err
	}
	c.scb = c.offset(offset)
	if err := c.dma(iscp, []byte{0}, true); err != nil { // ISCP busy byte
		return err
	}
	c.ready, c.rfa = true, null
	c.status = statusCX | statusCNA
	c.interrupt = true
	return c.write16(c.scb, c.status)
}

// runCommands executes the command list from the given offset.
func (c *Controller) runCommands(next uint16) error {
	for steps := 0; next != null; steps++ {
		if steps > 4096 {
			return fmt.Errorf("i82586: command list does not end")
		}
		block := c.offset(next)
		word, err := c.read16(block + 2)
		if err != nil {
			return err
		}
		if err := c.write16(block, cbBusy); err != nil {
			return err
		}
		ok, result, err := c.command(block, word&7)
		if err != nil {
			return err
		}
		status := uint16(cbComplete) | result
		if ok {
			status |= cbOK
		}
		if err := c.write16(block, status); err != nil {
			return err
		}
		if word&cbInt != 0 {
			c.status |= statusCX
		}
		if word&cbEL != 0 {
			break
		}
		if word&cbSuspend != 0 {
			c.status = c.status&^0x700 | cuSuspended | statusCNA
			return nil
		}
		if next, err = c.read16(block + 4); err != nil {
			return err
		}
	}
	c.status = c.status&^0x700 | cuIdle | statusCNA
	return nil
}

func (c *Controller) command(block uint32, kind uint16) (bool, uint16, error) {
	switch kind {
	case 0, 6, 7: // NOP, dump, diagnose
		return true, 0, nil
	case 1: // individual address setup
		return true, 0, c.dma(block+6, c.ia[:], false)
	case 2: // configure
		var cfg [12]byte
		if err := c.dma(block+6, cfg[:], false); err != nil {
			return false, 0, err
		}
		count := cfg[0] & 0x0f
		c.inBuffer = count >= 4 && cfg[3]&0x08 != 0
		c.promisc = count >= 9 && cfg[8]&1 != 0
		return true, 0, nil
	case 3: // multicast setup
		count, err := c.read16(block + 6)
		if err != nil {
			return false, 0, err
		}
		count &= 0x3fff
		list := make([]byte, count-count%6)
		if err := c.dma(block+8, list, false); err != nil {
			return false, 0, err
		}
		c.multicast = c.multicast[:0]
		for i := 0; i+6 <= len(list); i += 6 {
			c.multicast = append(c.multicast, [6]byte(list[i:i+6]))
		}
		return true, 0, nil
	case 4: // transmit
		return c.transmit(block)
	case 5: // time domain reflectometry: the link has no fault
		return true, 0, c.write16(block+6, 0x8000)
	}
	return false, 0, nil
}

func (c *Controller) transmit(block uint32) (bool, uint16, error) {
	tbd, err := c.read16(block + 6)
	if err != nil {
		return false, 0, err
	}
	// The chip builds the header from the command block and its individual
	// address, unless AL-LOC says the buffers already hold it.
	var frame []byte
	if !c.inBuffer {
		header := make([]byte, 8)
		if err := c.dma(block+8, header, false); err != nil {
			return false, 0, err
		}
		frame = append(append(append(frame, header[:6]...), c.ia[:]...), header[6:8]...)
	}
	for steps := 0; tbd != null; steps++ {
		if steps > 1024 || len(frame) > ethernet.MaxFrame {
			return false, 0, nil
		}
		desc := c.offset(tbd)
		count, err := c.read16(desc)
		if err != nil {
			return false, 0, err
		}
		next, err := c.read16(desc + 2)
		if err != nil {
			return false, 0, err
		}
		address, err := c.read24(desc + 4)
		if err != nil {
			return false, 0, err
		}
		data := make([]byte, count&0x3fff)
		if err := c.dma(address, data, false); err != nil {
			return false, 0, err
		}
		frame = append(frame, data...)
		if count&rbdEOF != 0 {
			break
		}
		tbd = next
	}
	if len(frame) < 60 {
		frame = append(frame, make([]byte, 60-len(frame))...)
	}
	if len(frame) > ethernet.MaxFrame {
		return false, 0, nil
	}
	if c.port != nil {
		if err := c.port.Send(frame); err != nil {
			c.Dropped++
			return false, 0, nil
		}
	}
	c.Transmitted++
	return true, 0, nil
}

func (c *Controller) accepts(dest [6]byte) bool {
	if c.promisc || dest == c.ia || dest == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
		return true
	}
	if dest[0]&1 != 0 {
		for _, m := range c.multicast {
			if m == dest {
				return true
			}
		}
	}
	return false
}

// Poll delivers frames waiting on the Ethernet port to the receive unit.
func (c *Controller) Poll() error {
	if c.port == nil || !c.ready {
		return nil
	}
	for i := 0; i < 16; i++ {
		if c.status&0x70 != ruReady {
			return nil
		}
		frame := c.port.Receive()
		if frame == nil {
			return nil
		}
		if len(frame) < 14 || !c.accepts([6]byte(frame[:6])) {
			continue
		}
		// Frames on the switch carry no padding or FCS; the wire minimum
		// is 60 bytes before the checksum.
		if len(frame) < 60 {
			frame = append(frame[:len(frame):len(frame)], make([]byte, 60-len(frame))...)
		}
		if err := c.receive(frame); err != nil {
			return err
		}
	}
	return nil
}

// receive stores one frame in the next free RFD and its receive buffer
// descriptors. The header goes in the RFD unless AL-LOC places it in the
// buffers with the data.
func (c *Controller) receive(frame []byte) error {
	if c.rfa == null {
		c.noResources()
		return nil
	}
	rfd := c.offset(c.rfa)
	command, err := c.read16(rfd + 2)
	if err != nil {
		return err
	}
	link, err := c.read16(rfd + 4)
	if err != nil {
		return err
	}
	rbd, err := c.read16(rfd + 6)
	if err != nil {
		return err
	}
	// Only the first RFD names its buffers; later frames continue in the
	// next free receive buffer descriptor.
	if rbd == null && c.nextRBD != null {
		// The chip records where the frame's buffers start.
		rbd = c.nextRBD
		if err := c.write16(rfd+6, rbd); err != nil {
			return err
		}
	}
	data := frame
	if !c.inBuffer {
		if err := c.dma(rfd+8, frame[:14], true); err != nil {
			return err
		}
		data = frame[14:]
	}
	for rbd != null && len(data) > 0 {
		desc := c.offset(rbd)
		size, err := c.read16(desc + 8)
		if err != nil {
			return err
		}
		address, err := c.read24(desc + 4)
		if err != nil {
			return err
		}
		n := min(len(data), int(size&0x3fff))
		if err := c.dma(address, data[:n], true); err != nil {
			return err
		}
		data = data[n:]
		count := uint16(n) | rbdFilled
		if len(data) == 0 {
			count |= rbdEOF
		}
		if err := c.write16(desc, count); err != nil {
			return err
		}
		if rbd, err = c.read16(desc + 2); err != nil {
			return err
		}
		if size&rbdEL != 0 {
			rbd = null
		}
	}
	c.nextRBD = rbd
	status := uint16(cbComplete)
	if len(data) == 0 {
		status |= cbOK
		c.Received++
	} else {
		c.Dropped++
	}
	if err := c.write16(rfd, status); err != nil {
		return err
	}
	c.status |= statusFR
	c.interrupt = true
	if command&cbEL != 0 || link == null {
		c.rfa = null
		c.noResources()
	} else {
		c.rfa = link
	}
	return c.write16(c.scb, c.status)
}

func (c *Controller) noResources() {
	c.status = c.status&^0x70 | ruNoRes | statusRNR
	c.interrupt = true
	_ = c.write16(c.scb, c.status)
}
