package cc

import (
	"encoding/binary"

	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor"
)

const (
	goldfishFBAddress = 0xff012000
	goldfishFBIRQ     = 11 // Available through both the legacy PIC and IOAPIC.
)

func (p *pc) goldfishFramebufferMMIO(ex hypervisor.X86Exit) error {
	offset := ex.Address - goldfishFBAddress
	if ex.Write {
		var data [8]byte
		copy(data[:], ex.Data)
		return p.goldfishFB.Write(offset, int(ex.Size), binary.LittleEndian.Uint64(data[:]), p.now())
	}
	value, err := p.goldfishFB.Read(offset, int(ex.Size))
	if err != nil {
		return err
	}
	p.cpu.CompleteMMIORead(value, uint32(ex.Size))
	return nil
}

func (p *pc) goldfishDisplay() []byte {
	if p.goldfishFB == nil {
		return nil
	}
	if p.goldfishScanout == nil {
		p.goldfishScanout = make([]byte, ramfb.Pixels+int(p.goldfishFB.Width*p.goldfishFB.Height)*2)
	}
	if p.goldfishFB.Scanout(p.goldfishScanout) {
		return p.goldfishScanout
	}
	return nil
}
