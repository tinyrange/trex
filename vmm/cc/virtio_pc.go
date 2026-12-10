package cc

import (
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/vmm"
	"j5.nz/cc/hypervisor"
)

const (
	pcVirtioDiskSlot   = 8
	pcVirtioDiskCount  = 8
	pcVirtioDiskMemory = 0xd0000000
	pcVirtioBARSize    = 0x10000
	pcVirtioGPUSlot    = pcVirtioDiskSlot + pcVirtioDiskCount
	pcVirtioGPUMemory  = pcVirtioDiskMemory + pcVirtioDiskCount*pcVirtioBARSize
)

type readOnlyVirtioDisk struct{ block.Device }

func (d readOnlyVirtioDisk) Capabilities() block.Capabilities {
	caps := d.Device.Capabilities()
	caps.Writable, caps.Flush, caps.Trim, caps.Zero = false, false, false, false
	caps.Extents, caps.Prefetch = false, false
	return caps
}

func (p *pc) attachVirtioDisks(disks []vmm.Disk) error {
	accelerator, ok := p.cpu.(interface{ SetMSI(uint64, uint32) error })
	if !ok {
		return fmt.Errorf("PC virtio disks require accelerator MSI support")
	}
	dma := func(address, size uint64, _ bool) ([]byte, error) {
		return p.inputMemory(address, size)
	}
	for _, disk := range disks {
		source := disk.Device
		if disk.ReadOnly {
			source = readOnlyVirtioDisk{source}
		}
		bar := uint32(pcVirtioDiskMemory + disk.Unit*pcVirtioBARSize)
		p.virtioDisks[disk.Unit] = newVirtioPCIBlock(0, bar, source, dma, accelerator.SetMSI).virtioPCI
	}
	p.hasVirtioDisk = true
	return nil
}

func (p *pc) hasVirtioPCI() bool {
	return p.hasVirtioDisk || p.virtioGPUPCI != nil || len(p.virtioConsoles) != 0
}

func (p *pc) virtioDeviceAtConfig(address uint32) *virtioPCI {
	if address&0x80ff0000 != 0x80000000 {
		return nil
	}
	slot := int(address >> 11 & 31)
	function := int(address >> 8 & 7)
	if slot >= pcVirtioConsoleSlot {
		unit := (slot-pcVirtioConsoleSlot)*8 + function
		if unit < len(p.virtioConsoles) {
			return p.virtioConsoles[unit].virtioPCI
		}
		return nil
	}
	if function != 0 {
		return nil
	}
	if slot == pcVirtioGPUSlot {
		return p.virtioGPUPCI
	}
	unit := slot - pcVirtioDiskSlot
	if unit < 0 || unit >= len(p.virtioDisks) {
		return nil
	}
	return p.virtioDisks[unit]
}

func (p *pc) virtioPCIMMIO(ex hypervisor.X86Exit) (bool, error) {
	for _, disk := range p.virtioDisks {
		if handled, err := p.virtioBAR(disk, ex); handled {
			return true, err
		}
	}
	for _, console := range p.virtioConsoles {
		if handled, err := p.virtioBAR(console.virtioPCI, ex); handled {
			return true, err
		}
	}
	return p.virtioBAR(p.virtioGPUPCI, ex)
}

func (p *pc) virtioBAR(device *virtioPCI, ex hypervisor.X86Exit) (bool, error) {
	width := int(ex.Size)
	if device == nil || !device.contains(ex.Address, width) || device.configContains(ex.Address, width) {
		return false, nil
	}
	if ex.Write {
		return true, device.write(ex.Address, width, loadLE(ex.Data, width))
	}
	value, err := device.read(ex.Address, width)
	if err == nil {
		p.cpu.CompleteMMIORead(value, uint32(width))
	}
	return true, err
}

func (p *pc) attachVirtioPCIGPU(virgl bool) error {
	accelerator, ok := p.cpu.(interface{ SetMSI(uint64, uint32) error })
	if !ok {
		return fmt.Errorf("PC virtio GPU requires accelerator MSI support")
	}
	var gpu *hypervisor.VirtioGPU
	var err error
	if virgl {
		gpu, err = hypervisor.NewVirGLGPU(1280, 720, nvmeMemory{p})
	} else {
		gpu, err = hypervisor.NewVirtioGPU(0, 0, 0, 1280, 720, nvmeMemory{p}, nil)
	}
	if err != nil {
		return err
	}
	p.virtioGPU = gpu
	p.virtioGPUPCI = newVirtioPCI(virtioPCIOptions{
		BAR: pcVirtioGPUMemory, VendorID: 0x1af4, DeviceID: 0x1050,
		SubsystemVendorID: 0x1af4, SubsystemID: 16,
		Class: 3, Subclass: 0x80, Revision: 1, QueueCount: 2, Reset: gpu.Reset,
		Offered: gpu.Features, DeviceConfig: gpu.Config,
		DeviceWrite: func(offset uint64, size int, value uint64) error {
			if offset != 4 || size != 4 {
				return fmt.Errorf("virtio GPU: invalid configuration write")
			}
			gpu.ClearEvents(uint32(value))
			return nil
		},
		QueueRequest: func(queue uint16, parts []virtioBuffer) (uint32, bool, error) {
			var request []byte
			for _, part := range parts {
				if !part.write {
					request = append(request, part.data...)
				}
			}
			response := gpu.Command(queue, request)
			var written int
			for _, part := range parts {
				if part.write {
					written += copy(part.data, response[written:])
				}
			}
			return uint32(written), true, nil
		},
	}, func(address, size uint64, _ bool) ([]byte, error) {
		return p.inputMemory(address, size)
	}, accelerator.SetMSI)
	return nil
}
