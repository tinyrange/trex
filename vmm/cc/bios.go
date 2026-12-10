package cc

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/tinyrange/trex/emulator/uefi"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/device"
	"github.com/tinyrange/trex/vmm/goldfish"
	"j5.nz/cc/hypervisor"
	"j5.nz/cc/hypervisor/x86state"
)

const biosPort = 0xf1

// pc implements firmware against guest memory and a portable block device.
// Interrupt entries execute small real-mode ROM routines; native execution
// retains all mode switches and executes the original boot sector and loader.
type pc struct {
	sound           *sb16
	devices         device.Bus
	nvme            *pciNVMe
	performance     *pcPerformance
	biosDiskCalls   []any
	biosCalls       []any
	biosCounts      [256]uint64
	a20Disabled     bool
	biosKeyExtended bool
	biosKeyPause    byte
	darwin          map[string]any
	darwinSymbols   map[string]uint64
	serial          uart16550Device
	efiTrace        []any
	efi             *uefi.Firmware
	efiMemory       *efiMemory
	acpi            *acpiPM
	hpet            *hpet
	smc             *smc
	nic             *ne2000
	pciNIC          *e1000
	framebuffer     []byte
	goldfishFB      *goldfish.Framebuffer
	goldfishScanout []byte
	legacyDisplay   bool
	input           *virtioInput
	channelMemory   []byte
	channelName     string
	channelKind     string
	cpus            []hypervisor.X86 // CPU0 owns the machine; cpu selects the serialized exit owner.
	cpu             hypervisor.X86
	ram             []byte
	disk            vmm.Disk
	geometry        vmm.CHSGeometry
	biosGeometry    vmm.CHSGeometry
	now             func() time.Time
	started         time.Time
	console         []byte
	cursor          uint16
	mode            byte
	ports           map[uint16]byte
	cmos            [128]byte
	cmosIndex       byte
	unsupportedBIOS map[string]uint64
	lastService     string
	rtcNext         time.Time
	rtcIRQ          bool
	ide             *ide
	asyncDMAReads   bool
	dmaRead         *ideDMARead
	vga             *vga
	inputTrace      []string
	keyboard        *keyboard
	rtcTrace        []any
	biosMouse       biosMouse
	videoPacket     videoPacket
	pciAddress      uint32
	pciIDE          *pciIDE
	isaBridge       bool
	pciDisplay      *pciDisplay
	svga            *svgaDisplay
	virtioGPU       *hypervisor.VirtioGPU
	virtioGPUPCI    *virtioPCI
	virtioConsoles  []*virtioConsole
	virtioDisks     [pcVirtioDiskCount]*virtioPCI
	hasVirtioDisk   bool
	uhci            *uhci

	runSlots         chan struct{}
	runSlice         time.Duration
	preparedTemplate []byte
	rewind           *ramRewind
}

func newPC(cpu hypervisor.X86, ram []byte, disk vmm.Disk, now func() time.Time) (*pc, error) {
	return newPCBoot(cpu, ram, disk, now, true)
}

func newPCBoot(cpu hypervisor.X86, ram []byte, disk vmm.Disk, now func() time.Time, legacyBoot bool) (*pc, error) {
	p := &pc{cpu: cpu, ram: ram, disk: disk, now: now, started: now(), mode: 3, ports: make(map[uint16]byte)}
	p.serial.SetIRQ, p.serial.Modem = cpu.SetIRQ, 0xb0
	p.cmos[0x0a], p.cmos[0x0b] = 0x26, 2
	if disk.Device != nil {
		size := disk.Device.Geometry().Size
		p.geometry = vmm.CHSGeometry{Cylinders: int(size / 512 / 16 / 63), Heads: 16, Sectors: 63}
		if disk.CHS != nil {
			p.geometry = *disk.CHS
		}
		if p.geometry.Cylinders > 16383 {
			p.geometry.Cylinders = 16383
		}
		p.biosGeometry = p.geometry
		if disk.CHS == nil {
			p.biosGeometry = translatedGeometry(uint64(size / 512))
		}
	}
	p.ide = newIDE(disk, p.geometry, cpu.SetIRQ)
	p.vga = newVGA(ram[0xb8000:0xc0000])
	p.keyboard = newKeyboard(cpu.SetIRQ)
	if gate, ok := cpu.(interface{ SetA20(bool) error }); ok {
		p.keyboard.a20 = gate.SetA20
	}
	p.input = &virtioInput{memory: p.inputMemory, irq: cpu.SetIRQ}
	p.initializeCMOS()
	for i := 0; i < 256; i++ {
		binary.LittleEndian.PutUint16(ram[i*4:], uint16(0x1000+i*4))
		binary.LittleEndian.PutUint16(ram[i*4+2:], 0xf000)
		// Low vectors retain exception and BIOS service traps. Unowned
		// software vectors have inert returns, not phantom host services.
		if i < 0x20 {
			copy(ram[0xf1000+i*4:], []byte{0xe6, biosPort, 0xcf, 0x90})
		} else {
			copy(ram[0xf1000+i*4:], []byte{0xcf, 0x90, 0x90, 0x90})
		}
	}
	// IRQ0 advances the BDA tick count and acknowledges the master PIC.
	copy(ram[0xf2000:], []byte{0x50, 0x1e, 0xb8, 0x40, 0, 0x8e, 0xd8, 0x66, 0xff, 0x06, 0x6c, 0, 0xcd, 0x1c, 0xb0, 0x20, 0xe6, 0x20, 0x1f, 0x58, 0xcf})
	binary.LittleEndian.PutUint16(ram[8*4:], 0x2000)
	ram[0xf1000+0x1c*4] = 0xcf // default user timer hook
	// The unclaimed software interrupt range has no BIOS service. Unclaimed
	// vectors return through IRET, allowing DOS extenders to probe/chains hooks.
	for i := 0x20; i < 256; i++ {
		ram[0xf1000+i*4] = 0xcf
	}
	// These BDA queries must execute in the ROM. A V86 monitor may emulate
	// private I/O ports instead of forwarding our host-service trap.
	binary.LittleEndian.PutUint16(ram[0x11*4:], 0x2620)
	copy(ram[0xf2620:], []byte{0x1e, 0xb8, 0x40, 0, 0x8e, 0xd8, 0xa1, 0x10, 0, 0x1f, 0xcf})
	binary.LittleEndian.PutUint16(ram[0x12*4:], 0x2600)
	copy(ram[0xf2600:], []byte{0x1e, 0xb8, 0x40, 0, 0x8e, 0xd8, 0xa1, 0x13, 0, 0x1f, 0xcf})
	// No NetBIOS provider is installed. Windows tests this vector for
	// zero before invoking INT 5Ch.
	clear(ram[0x5c*4 : 0x5c*4+4])
	p.installKeyboardFirmware()
	p.installMouseFirmware()
	p.installVideoFirmware()
	// POST programs the real interrupt controllers and timer before entering
	// the original MBR. These instructions execute against KVM's PC devices.
	// IRQ2 must remain enabled for the slave PIC, including a BIOS PS/2
	// handler whose OS driver saves/restores the POST mask around calls.
	post := []byte{0xfa}
	for _, io := range [][2]byte{{0x20, 0x11}, {0xa0, 0x11}, {0x21, 8}, {0xa1, 0x70}, {0x21, 4}, {0xa1, 2}, {0x21, 1}, {0xa1, 1}, {0x21, 0xf8}, {0xa1, 0xff}, {0x43, 0x36}, {0x40, 0}, {0x40, 0}} {
		post = append(post, 0xb0, io[1], 0xe6, io[0])
	}
	post = append(post, 0x31, 0xc0, 0xfb, 0xea, 0, 0x7c, 0, 0)
	copy(ram[0xf4000:], post)
	binary.LittleEndian.PutUint16(ram[0x410:], 0x0006) // VGA, no floppy, PS/2 pointing device
	binary.LittleEndian.PutUint16(ram[0x413:], 640)
	binary.LittleEndian.PutUint16(ram[0x44a:], 80)
	binary.LittleEndian.PutUint16(ram[0x44c:], 0x1000)
	binary.LittleEndian.PutUint16(ram[0x463:], 0x3d4)
	ram[0x449] = 3
	ram[0x484] = 24
	ram[0x485] = 16
	if disk.Device != nil {
		ram[0x475] = 1
	}
	copy(ram[0xffff5:], []byte("09/13/26"))
	ram[0xffffe] = 0xfc
	// AT system configuration table and fixed disk parameter table.
	copy(ram[0xf3000:], []byte{8, 0, 0xfc, 0, 1, 0x70, 0, 0, 0, 0})
	binary.LittleEndian.PutUint16(ram[0x104:], 0x3100)
	binary.LittleEndian.PutUint16(ram[0x106:], 0xf000)
	binary.LittleEndian.PutUint16(ram[0xf3100:], uint16(p.geometry.Cylinders))
	ram[0xf3102] = byte(p.geometry.Heads)
	ram[0xf310e] = byte(p.geometry.Sectors)
	for i := 0xb8000; i < 0xb8000+4000; i += 2 {
		ram[i] = ' '
		ram[i+1] = 7
	}
	p.vga.syncText()
	if !legacyBoot {
		return p, nil
	}
	if disk.Device == nil {
		return nil, fmt.Errorf("legacy boot requires a disk")
	}
	if n, err := disk.Device.ReadAt(ram[0x7c00:0x7e00], 0); err != nil || n != 512 {
		return nil, fmt.Errorf("read boot sector: %w", err)
	}
	if binary.LittleEndian.Uint16(ram[0x7dfe:]) != 0xaa55 {
		return nil, fmt.Errorf("disk has no boot signature")
	}
	s, err := cpu.SystemRegisters()
	if err != nil {
		return nil, err
	}
	seg := x86state.Segment{Limit: 0xffff, Present: 1, S: 1, Type: 3}
	s.Cs, s.Ds, s.Es, s.Ss, s.Fs, s.Gs = seg, seg, seg, seg, seg, seg
	s.Cs.Type = 11
	s.Cs.Base, s.Cs.Selector = 0xf0000, 0xf000
	s.Cr0 = 0x10
	s.Cr2 = 0
	s.Cr3 = 0
	s.Cr4 = 0
	s.Efer = 0
	s.Idt = x86state.DescriptorTable{Limit: 0x3ff}
	if err = cpu.SetSystemRegisters(s); err != nil {
		return nil, err
	}
	err = cpu.SetRegisters(x86state.Registers{Rip: 0x4000, Rsp: 0x7c00, Rdx: 0x80, Rflags: 2})
	return p, err
}

func (p *pc) initializeCMOS() {
	if p.disk.Device != nil {
		p.cmos[0x12] = 0xf0
		p.cmos[0x19] = 47
	}
	p.cmos[0x15] = 0x80
	p.cmos[0x16] = 2
	extended := uint16(min((len(p.ram)-(1<<20))/1024, 65535))
	binary.LittleEndian.PutUint16(p.cmos[0x17:], extended)
	binary.LittleEndian.PutUint16(p.cmos[0x30:], extended)
	binary.LittleEndian.PutUint16(p.cmos[0x1b:], uint16(p.geometry.Cylinders))
	p.cmos[0x1d] = byte(p.geometry.Heads)
	p.cmos[0x23] = byte(p.geometry.Sectors)
	// The AT CMOS checksum covers 10h..2Dh inclusive and is big-endian.
	// NT 3.1 HAL uses its validity to select the AT century byte at 32h;
	// an invalid checksum makes it probe the alternate byte at 37h.
	var sum uint16
	for _, v := range p.cmos[0x10:0x2e] {
		sum += uint16(v)
	}
	binary.BigEndian.PutUint16(p.cmos[0x2e:], sum)
}

func (p *pc) memory(addr, size uint64) ([]byte, error) {
	b, err := p.readRAM(addr, size)
	if err == nil {
		p.beforeRAMWrite(addr, size)
	}
	return b, err
}

// readRAM lends a read-only span to firmware readers.
func (p *pc) readRAM(addr, size uint64) ([]byte, error) {
	offset, err := ramOffset(uint64(len(p.ram)), addr, size)
	if err != nil {
		return nil, err
	}
	return p.ram[offset : offset+size], nil
}

// ramOffset translates a guest physical range into compact RAM backing. Never
// let firmware, inspection, or DMA treat the PCI hole as ordinary memory.
func ramOffset(total, addr, size uint64) (uint64, error) {
	low := min(total, uint64(pciMemoryBase))
	if addr <= low && size <= low-addr {
		return addr, nil
	}
	if total > low && addr >= highRAMBase {
		offset := addr - highRAMBase
		if offset <= total-low && size <= total-low-offset {
			return low + offset, nil
		}
	}
	return 0, fmt.Errorf("guest memory out of range: %#x+%#x", addr, size)
}

func (p *pc) inputMemory(addr, size uint64) ([]byte, error) {
	if addr < 0x100000 && (addr >= 0xa0000 || size > 0xa0000-addr) {
		return nil, fmt.Errorf("virtio DMA overlaps reserved PC memory")
	}
	return p.memory(addr, size)
}

// physical is a side-effect-free translation used by inspection. Firmware
// accesses use physicalPage and explicitly account for paging A/D bits.
func (p *pc) physical(address uint64, s x86state.SystemRegisters) (uint64, error) {
	if s.Efer&(1<<10) != 0 && s.Cr0&(1<<31) != 0 {
		return (efiMemory{p: p, system: &s}).physical(address)
	}
	physical, _, _, err := p.physicalPage(address, s, p.readRAM)
	return physical, err
}

func (p *pc) physicalPage(address uint64, s x86state.SystemRegisters, span func(uint64, uint64) ([]byte, error)) (uint64, []byte, []byte, error) {
	if s.Cr0&(1<<31) == 0 {
		return address, nil, nil, nil
	}
	if s.Cr4&(1<<5) != 0 {
		return p.physicalPAEPage(address, s.Cr3, span)
	}
	dir, err := span((s.Cr3&0xfffff000)+(address>>22&1023)*4, 4)
	if err != nil {
		return 0, nil, nil, err
	}
	pde := uint64(binary.LittleEndian.Uint32(dir))
	if pde&1 == 0 {
		return 0, nil, nil, fmt.Errorf("unmapped PDE for %#x", address)
	}
	if pde&128 != 0 && s.Cr4&16 != 0 {
		return pde&0xffc00000 | address&0x3fffff, dir, dir, nil
	}
	table, err := span((pde&0xfffff000)+(address>>12&1023)*4, 4)
	if err != nil {
		return 0, nil, nil, err
	}
	pte := uint64(binary.LittleEndian.Uint32(table))
	if pte&1 == 0 {
		return 0, nil, nil, fmt.Errorf("unmapped PTE for %#x", address)
	}
	return pte&0xfffff000 | address&4095, dir, table, nil
}
func setLow(r *uint64, v uint16) { *r = (*r &^ 0xffff) | uint64(v) }
func setAH(r *uint64, v byte)    { *r = (*r &^ 0xff00) | uint64(v)<<8 }

func (p *pc) bios() error {
	p.beforeRAMWrite(0x400, 0x100) // direct BIOS Data Area updates
	if err := p.cpu.CompleteIO(); err != nil {
		return err
	}
	r, err := p.cpu.Registers()
	if err != nil {
		return err
	}
	s, err := p.cpu.SystemRegisters()
	if err != nil {
		return err
	}
	addr := s.Cs.Base + r.Rip
	// PCI BIOS callers may map the ROM anywhere in their linear address
	// space. Identify this far-call entry by its translated physical address;
	// it has no real-mode interrupt frame to update on the stack.
	if s.Cr0&1 != 0 && r.Rflags&(1<<17) == 0 {
		physical, translateErr := p.physical(addr, s)
		if translateErr == nil && physical == pciBIOSEntry+2 {
			status, err := p.pciBIOS(&r)
			if err != nil {
				return err
			}
			setAH(&r.Rax, status)
			r.Rflags &^= 1
			if status != 0 {
				r.Rflags |= 1
			}
			return p.cpu.SetRegisters(r)
		}
	}
	if addr == 0xf2105 {
		p.keyboardScan(byte(r.Rax))
		return nil
	}
	if addr == 0xf2202 {
		addr = 0xf1000 + 0x16*4 + 2
	}
	mouseTrap := addr == 0xf2507 || addr == 0xf2582
	if !mouseTrap && (addr < 0xf1000 || addr >= 0xf1400 || (addr-0xf1000)%4 != 2) {
		return fmt.Errorf("BIOS trap outside firmware: %#x", addr)
	}
	vector := (addr - 0xf1000) / 4
	if mouseTrap {
		vector = 0x15
	}
	ah, al := byte(r.Rax>>8), byte(r.Rax)
	p.lastService = fmt.Sprintf("INT %02x AX=%04x", vector, uint16(r.Rax))
	flagsAddress := s.Ss.Base + uint64(uint16(r.Rsp+4))
	flags, err := p.biosReadContext(flagsAddress, 2, s)
	if err != nil {
		return err
	}
	f := binary.LittleEndian.Uint16(flags)
	frameIP, err := p.biosReadContext(s.Ss.Base+uint64(uint16(r.Rsp)), 2, s)
	if err != nil {
		return err
	}
	frameCS, err := p.biosReadContext(s.Ss.Base+uint64(uint16(r.Rsp+2)), 2, s)
	if err != nil {
		return err
	}
	call := map[string]any{"vector": int(vector), "ax": int(uint16(r.Rax)), "bx": int(uint16(r.Rbx)), "cx": int(uint16(r.Rcx)), "dx": int(uint16(r.Rdx)), "ds": int(s.Ds.Selector), "es": int(s.Es.Selector), "caller": int64(uint64(binary.LittleEndian.Uint16(frameCS))*16 + uint64(binary.LittleEndian.Uint16(frameIP))), "caller_cs": int(binary.LittleEndian.Uint16(frameCS)), "caller_ip": int(binary.LittleEndian.Uint16(frameIP)), "ss": int(s.Ss.Selector), "sp": int(uint16(r.Rsp))}
	call["cr0"] = int64(s.Cr0)
	call["cr3"] = int64(s.Cr3)
	if vector == 0x13 {
		if ah == 2 || ah == 3 {
			linear := s.Es.Base + uint64(uint16(r.Rbx))
			call["buffer_linear"] = int64(linear)
			if physical, e := p.physical(linear, s); e == nil {
				call["buffer_physical"] = int64(physical)
			} else {
				call["translation_error"] = e.Error()
			}
		}
		p.biosDiskCalls = append(p.biosDiskCalls, call)
		if len(p.biosDiskCalls) > 8 {
			p.biosDiskCalls = p.biosDiskCalls[1:]
		}
	}
	p.biosCounts[vector]++
	p.biosCalls = append(p.biosCalls, call)
	if len(p.biosCalls) > 16 {
		p.biosCalls = p.biosCalls[1:]
	}
	defer func() { call["return_ax"] = int(uint16(r.Rax)); call["return_flags"] = int(f) }()
	carry := false
	unsupported := func() { p.observeUnsupportedBIOS(p.lastService); carry = true; setAH(&r.Rax, 0x86) }
	switch vector {
	case 0x10:
		carry, err = p.videoBIOS(&r, &s.Es.Selector)
		s.Es.Base = uint64(s.Es.Selector) << 4
		if err != nil {
			return err
		}
	case 0x11:
		setLow(&r.Rax, binary.LittleEndian.Uint16(p.ram[0x410:]))
	case 0x12:
		setLow(&r.Rax, 640)
	case 0x13:
		if byte(r.Rdx) != 0x80 || p.disk.Device == nil {
			carry = true
			setAH(&r.Rax, 1)
			break
		}
		switch ah {
		case 0, 1, 0x0c, 0x10:
			setAH(&r.Rax, 0)
		case 2, 3:
			g := p.biosGeometry
			c := int(byte(r.Rcx>>8)) | int(byte(r.Rcx)&0xc0)<<2
			h := int(byte(r.Rdx >> 8))
			sec := int(byte(r.Rcx) & 63)
			count := int(al)
			lba := (c*g.Heads+h)*g.Sectors + sec - 1
			if count == 0 || c >= g.Cylinders || h >= g.Heads || sec < 1 || sec > g.Sectors {
				carry = true
				setAH(&r.Rax, 4)
				break
			}
			bufferAddress := s.Es.Base + uint64(uint16(r.Rbx))
			buf, e := p.biosReadContext(bufferAddress, uint64(count*512), s)
			if e != nil {
				return e
			}
			if ah == 3 {
				w, ok := p.disk.Device.(io.WriterAt)
				if !ok || p.disk.ReadOnly {
					e = fmt.Errorf("read-only disk")
				} else {
					_, e = w.WriteAt(buf, int64(lba)*512)
				}
			} else {
				n, readErr := p.disk.Device.ReadAt(buf, int64(lba)*512)
				e = readErr
				if n > 0 {
					if writeErr := p.biosCopy(bufferAddress, buf[:n], true, s); writeErr != nil {
						e = writeErr
					}
				}
			}
			if e != nil {
				carry = true
				setAH(&r.Rax, 4)
			} else {
				setAH(&r.Rax, 0)
			}
		case 8:
			c := p.biosGeometry.Cylinders - 1
			setLow(&r.Rcx, uint16((c&255)<<8|(c>>8)<<6|p.biosGeometry.Sectors))
			setLow(&r.Rdx, uint16((p.biosGeometry.Heads-1)<<8|1))
			setAH(&r.Rax, 0)
		case 0x15:
			setAH(&r.Rax, 3)
			count := uint32(p.disk.Device.Geometry().Size / 512)
			setLow(&r.Rcx, uint16(count>>16))
			setLow(&r.Rdx, uint16(count))
		case 0x41:
			if uint16(r.Rbx) != 0x55aa {
				carry = true
				setAH(&r.Rax, 1)
				break
			}
			setLow(&r.Rbx, 0xaa55)
			setLow(&r.Rcx, 1) // Fixed-disk access subset; no removable media.
			setAH(&r.Rax, 0x21)
		case 0x42, 0x43:
			status := p.extendedDiskTransfer(s.Ds.Base+uint64(uint16(r.Rsi)), ah == 0x43, al, s)
			carry = status != 0
			setAH(&r.Rax, status)
		case 0x44, 0x47:
			status := p.extendedDiskPosition(s.Ds.Base+uint64(uint16(r.Rsi)), ah == 0x44, s)
			carry = status != 0
			setAH(&r.Rax, status)
		case 0x48:
			status := p.extendedDiskParameters(s.Ds.Base+uint64(uint16(r.Rsi)), s)
			carry = status != 0
			setAH(&r.Rax, status)
		default:
			carry = true
			setAH(&r.Rax, 1)
		}
	case 0x14:
		status, supported, err := p.serialBIOS(ah, al, uint16(r.Rdx))
		if err != nil {
			return err
		}
		if supported {
			setLow(&r.Rax, status)
		} else {
			unsupported()
		}
	case 0x17:
		// No parallel ports are advertised.
		unsupported()
	case 0x15:
		switch ah {
		case 0xe8:
			if !p.extendedMemory(&r, s) {
				unsupported()
			}
		case 0xc2:
			status := p.mouseBIOS(&r, s)
			carry = status != 0
			setAH(&r.Rax, status)
		case 0x87:
			status := p.moveExtendedMemory(s.Es.Base+uint64(uint16(r.Rsi)), uint16(r.Rcx), s)
			setAH(&r.Rax, status)
			carry = status != 0
		case 0x88:
			setLow(&r.Rax, uint16(min((len(p.ram)-(1<<20))/1024, 0xfc00)))
		case 0xc0:
			s.Es.Base = 0xf0000
			s.Es.Selector = 0xf000
			setLow(&r.Rbx, 0x3000)
			setAH(&r.Rax, 0)
		case 0xc1:
			unsupported()
		case 0x24:
			switch al {
			case 0, 1:
				if al == 0 {
					p.keyboard.output &^= 2
					p.ports[0x92] &^= 2
				} else {
					p.keyboard.output |= 2
				}
				if err := p.updateA20(); err != nil {
					return err
				}
				setAH(&r.Rax, 0)
			case 2:
				setLow(&r.Rax, 0)
				if !p.a20Disabled {
					r.Rax |= 1
				}
			case 3:
				setAH(&r.Rax, 0)
				setLow(&r.Rbx, 3)
			default:
				unsupported()
			}
		case 0x86, 0x90, 0x91:
			setAH(&r.Rax, 0)
		default:
			unsupported()
		}
	case 0x16:
		if !p.keyboardBIOS(&r, &f) {
			unsupported()
		}
		// INT16 preserves CF; only status queries modify the saved ZF.
		carry = f&1 != 0
	case 0x1a:
		t := p.now().UTC()
		bcd := func(v int) uint16 { return uint16(v/10*16 + v%10) }
		switch ah {
		case 0xb1:
			status, pciErr := p.pciBIOS(&r)
			if pciErr != nil {
				return pciErr
			}
			setAH(&r.Rax, status)
			carry = status != 0
		case 0:
			ticks := binary.LittleEndian.Uint32(p.ram[0x46c:])
			setLow(&r.Rcx, uint16(ticks>>16))
			setLow(&r.Rdx, uint16(ticks))
			r.Rax = r.Rax&^255 | uint64(p.ram[0x470])
			p.ram[0x470] = 0
		case 1:
			binary.LittleEndian.PutUint32(p.ram[0x46c:], uint32(uint16(r.Rcx))<<16|uint32(uint16(r.Rdx)))
			p.ram[0x470] = 0
		case 2:
			setLow(&r.Rcx, bcd(t.Hour())<<8|bcd(t.Minute()))
			setLow(&r.Rdx, bcd(t.Second())<<8)
		case 4:
			setLow(&r.Rcx, bcd(t.Year()/100)<<8|bcd(t.Year()%100))
			setLow(&r.Rdx, bcd(int(t.Month()))<<8|bcd(t.Day()))
		default:
			unsupported()
		}
	default:
		return fmt.Errorf("unhandled %s", p.lastService)
	}
	f &^= 1
	if carry {
		f |= 1
	}
	binary.LittleEndian.PutUint16(flags, f)
	if err = p.biosCopy(flagsAddress, flags, true, s); err != nil {
		return err
	}
	if err = p.cpu.SetSystemRegisters(s); err != nil {
		return err
	}
	return p.cpu.SetRegisters(r)
}

func (p *pc) putchar(c byte) {
	if len(p.console) < 65536 {
		p.console = append(p.console, c)
	}
	row, col := int(p.cursor>>8), int(p.cursor&255)
	switch c {
	case '\r':
		col = 0
	case '\n':
		row++
	case '\b':
		if col > 0 {
			col--
		}
	default:
		if row < 25 && col < 80 {
			p.ram[0xb8000+row*160+col*2] = c
		}
		col++
		if col == 80 {
			col = 0
			row++
		}
	}
	if row >= 25 {
		copy(p.ram[0xb8000:0xb8000+3840], p.ram[0xb8000+160:0xb8000+4000])
		for i := 0xb8000 + 3840; i < 0xb8000+4000; i += 2 {
			p.ram[i] = ' '
			p.ram[i+1] = 7
		}
		row = 24
	}
	p.cursor = uint16(row<<8 | col)
	binary.LittleEndian.PutUint16(p.ram[0x450:], p.cursor)
}
