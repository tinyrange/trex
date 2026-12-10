package cc

import (
	"fmt"

	"github.com/tinyrange/trex/vmm/device"
	"github.com/tinyrange/trex/vmm/goldfish"

	"j5.nz/cc/hypervisor"
)

const (
	virtioGPUAddress = 0xfeb10000
	virtioGPUSize    = 0x1000
	virtioGPUIRQ     = 23
)

// Debugger stepping and ordinary execution must use the same device bus.
func (p *pc) handleMMIO(ex hypervisor.X86Exit) error {
	if ex.Size == 0 || ex.Size > 8 || uint64(ex.Size) > ^uint64(0)-ex.Address {
		return fmt.Errorf("invalid MMIO range address=%#x size=%d", ex.Address, ex.Size)
	}
	ex.Address = p.cpuAddress(ex.Address)
	if p.devices.Len() != 0 {
		data := ex.Data
		if !ex.Write {
			data = make([]byte, int(ex.Size))
		}
		handled, err := p.devices.Transfer(device.Memory, ex.Address, int(ex.Size), 1, ex.Write, data, p.devicePosition)
		if err != nil {
			return err
		}
		if handled {
			if !ex.Write {
				var value uint64
				for i, b := range data {
					value |= uint64(b) << (8 * i)
				}
				p.cpu.CompleteMMIORead(value, uint32(ex.Size))
			}
			return nil
		}
	}
	if p.legacyDisplay && ex.Address >= legacyDisplayAddress && ex.Address+uint64(ex.Size) <= legacyDisplayAddress+legacyDisplaySize {
		var value uint64
		if ex.Write {
			p.beforeRAMWrite(ex.Address, uint64(ex.Size))
		}
		for index := uint8(0); index < ex.Size; index++ {
			if ex.Write {
				p.ram[ex.Address+uint64(index)] = ex.Data[index]
			} else {
				value |= uint64(p.ram[ex.Address+uint64(index)]) << (index * 8)
			}
		}
		if !ex.Write {
			p.cpu.CompleteMMIORead(value, uint32(ex.Size))
		}
		return nil
	}
	if p.pciNIC != nil && p.pciNIC.contains(ex.Address, ex.Size) {
		return p.pciNIC.mmio(ex, p.cpu)
	}
	if p.nvme != nil && p.nvme.contains(ex.Address, ex.Size) {
		return p.nvme.mmio(ex, p.cpu)
	}
	if p.hasVirtioPCI() {
		if handled, err := p.virtioPCIMMIO(ex); handled {
			return err
		}
	}
	if p.virtioGPU != nil && p.virtioGPUPCI == nil && p.virtioGPU.Contains(ex.Address, int(ex.Size)) {
		if ex.Write {
			var value uint64
			for i := uint8(0); i < ex.Size; i++ {
				value |= uint64(ex.Data[i]) << (8 * i)
			}
			return p.virtioGPU.Write(ex.Address, int(ex.Size), value)
		}
		value, err := p.virtioGPU.Read(ex.Address, int(ex.Size))
		if err == nil {
			p.cpu.CompleteMMIORead(value, uint32(ex.Size))
		}
		return err
	}
	if p.hpet != nil && ex.Address >= hpetAddress && ex.Address < hpetAddress+0x400 {
		return p.hpet.mmio(ex, p.cpu, p.now())
	}
	if p.goldfishFB != nil && ex.Address >= goldfishFBAddress && ex.Address+uint64(ex.Size) <= goldfishFBAddress+goldfish.FramebufferSize {
		return p.goldfishFramebufferMMIO(ex)
	}
	if ex.Address >= inputAddress && ex.Address < inputAddress+0x1000 {
		return p.input.mmio(ex, p.cpu)
	}
	// The TPM TIS window. This PC has no TPM: the bus floats high, as on a
	// board without the module, so operating systems that probe it (NetBSD's
	// loader and kernel do) see an absent device instead of a fault.
	const tpmBase, tpmSize = 0xfed40000, 0x5000
	if ex.Address >= tpmBase && ex.Address+uint64(ex.Size) <= tpmBase+tpmSize {
		if !ex.Write {
			p.cpu.CompleteMMIORead(^uint64(0)>>(64-8*uint64(ex.Size)), uint32(ex.Size))
		}
		return nil
	}
	// The PC BIOS decode window at the top of the 32-bit address space
	// aliases the legacy E0000-FFFFF firmware bytes. Boot loaders scan this
	// window for machine identification structures in protected mode.
	const romBase = 0xfffe0000
	if ex.Address >= romBase && ex.Address <= 1<<32-uint64(ex.Size) && len(p.ram) >= 1<<20 {
		if !ex.Write {
			var value uint64
			offset := 0xe0000 + ex.Address - romBase
			for i := uint8(0); i < ex.Size; i++ {
				value |= uint64(p.ram[offset+uint64(i)]) << (i * 8)
			}
			p.cpu.CompleteMMIORead(value, uint32(ex.Size))
		}
		return nil
	}
	// Below the BIOS alias, the top 16 MiB is the chipset's firmware decode
	// range; this PC has no flash there. ReactOS 0.4.16's rosload.exe tags
	// spinlock owners with the processor block's thread word (0xffdff124)
	// before it enables paging. Nothing probes this range for an absent
	// device (unlike the TPM window), so like the QEMU control, reads return
	// zero and writes are ignored.
	const firmwareDecodeBase = 0xff000000
	if ex.Address >= firmwareDecodeBase && ex.Address+uint64(ex.Size) <= romBase {
		if !ex.Write {
			p.cpu.CompleteMMIORead(0, uint32(ex.Size))
		}
		return nil
	}
	// Conventional physical space above installed low RAM is an unassigned
	// bus range, not VGA. Win9x probes one page beyond reported RAM while
	// checking memory aliases. Like the QEMU control, reads return zero and
	// writes have no storage. Keep PCI/device apertures outside this range
	// strict so an unsupported device cannot silently look functional.
	lowEnd := min(uint64(len(p.ram)), uint64(pciMemoryBase))
	if ex.Size > 0 && ex.Size <= 8 && ex.Address >= lowEnd && ex.Address < uint64(pciMemoryBase) && uint64(ex.Size) <= uint64(pciMemoryBase)-ex.Address {
		if !ex.Write {
			p.cpu.CompleteMMIORead(0, uint32(ex.Size))
		}
		return nil
	}
	return p.vga.mmio(ex, p.cpu)
}
