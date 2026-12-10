// Package cc implements an in-process PC backend using CrumbleCracker.
package cc

import (
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"time"

	blockstar "github.com/tinyrange/trex/block/star"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/device"
	"github.com/tinyrange/trex/vmm/goldfish"
	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor"
)

// Low RAM stops before PCI MMIO; additional RAM starts above the 32-bit
// device window. Host backing remains compact across the physical hole.
const pciMemoryBase = 0xc0000000
const highRAMBase = 1 << 32

type Backend struct {
	// Devices constructs independent portable PCI models for each machine.
	Devices []device.Spec
	// PrivateAppleISA opts into native HVF ISA level 3 and Apple PAC services.
	PrivateAppleISA bool
	// RunTimeout bounds a caller-constructed ARM64 firmware run. Zero uses 30 seconds.
	RunTimeout               time.Duration
	ACPI, PCIIDE, HPET, UEFI bool
	PCIISABridge             bool
	// PCIDisplay exposes the TRF1 aperture as the 1234:cc02 PCI display device.
	PCIDisplay bool
	// SVGA exposes a VMware SVGA II display for guests with its stock driver.
	SVGA bool
	// NestedVMX exposes accelerator-supported Intel VMX to a directly booted Linux guest.
	NestedVMX bool
	I486      bool
	VirtioGPU bool
	VirGL     bool
	// LinuxRGB565 selects RGB565 for the direct Linux VESA framebuffer.
	LinuxRGB565 bool
	// GoldfishFB exposes the RGB565 Goldfish device through ACPI.
	GoldfishFB bool
	// USB enables the UHCI keyboard and absolute pointer.
	USB bool
	// SB16 opts into ISA DSP 4.05 PCM with DMA1/5 and bounded capture.
	SB16 bool
	// P390 enables the experimental original-driver PCI transport.
	P390 bool
	// P390S370 opts into native S/370 CPU compatibility over the ESA host ABI.
	P390S370 bool
	// P390Start supplies an explicit initial native mainframe TOD clock.
	P390Start time.Time
	// PIOOnly disables the PCI IDE disk's DMA capability.
	PIOOnly bool
	// IDEModel selects synthetic (default) or the native ich7-pata profile.
	IDEModel string
	// OverlayLimit bounds dirty snapshot memory; zero uses 256 MiB.
	OverlayLimit int64
	// CPUFactory selects a software execution engine while retaining identical
	// firmware and PC device semantics. Nil selects native KVM or WHP on x86.
	CPUFactory func(context.Context) (hypervisor.X86, error)
	// Name overrides the backend identity for an alternate CPU engine.
	Name string
}

func Available() bool {
	return (runtime.GOOS == "linux" || runtime.GOOS == "windows") && runtime.GOARCH == "amd64" || runtime.GOOS == "darwin" && runtime.GOARCH == "arm64"
}
func Capabilities() []string {
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		return arm64MachineCapabilities(vmm.Machine{Display: vmm.Display{Mode: "capturable"}})
	}
	caps := pcCapabilities()
	if hypervisor.ARM64Available() {
		seen := make(map[string]bool, len(caps))
		for _, c := range caps {
			seen[c] = true
		}
		for _, c := range arm64Capabilities() {
			if !seen[c] {
				caps = append(caps, c)
			}
		}
	}
	return caps
}
func pcCapabilities() []string {
	caps := []string{"boot.darwin", "boot.linux", "boot.amd64", "disk", "disk.bus.ide", "disk.bus.nvme", "disk.snapshot", "disk.geometry.chs", "display.capturable", "screenshot", "video.record.raw", "input.key", "input.pointer", "lifecycle.pause", "lifecycle.stop", "extension.cc.v1", "network.ethernet", "channel.shared-memory", "channel.serial"}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		caps = append(caps, "disk.bus.virtio", "channel.virtio-console")
	}
	return caps
}
func (b *Backend) ID() string {
	if b.Name != "" {
		return b.Name
	}
	return "cc.v1"
}
func (b *Backend) Capabilities() []string {
	caps := Capabilities()
	if b.CPUFactory != nil {
		caps = pcCapabilities()
	}
	if b.ID() != "cc.v1" {
		for j, c := range caps {
			if c == "extension.cc.v1" {
				caps[j] = "extension." + b.ID()
			}
		}
	}
	return caps
}
func (b *Backend) Validate(m vmm.Machine) []vmm.ValidationIssue {
	if b.VirGL && (!b.VirtioGPU || b.UEFI || m.Architecture != "x86_64" || m.Boot == nil || runtime.GOOS != "linux") {
		return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "virgl", Message: "VirGL requires a direct-boot x86-64 Linux PC with virtio_gpu on Linux", Backend: b.ID()}}
	}
	if b.LinuxRGB565 && (m.Boot == nil || m.Architecture != "x86_64" || m.Display.Mode != "capturable") {
		return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "linux_rgb565", Message: "RGB565 requires x86-64 direct Linux boot with a capturable display", Backend: b.ID()}}
	}
	if b.GoldfishFB && (m.Boot == nil || m.Architecture != "x86_64" || m.Display.Mode != "capturable" || b.LinuxRGB565 || b.SVGA || b.PCIDisplay || b.UEFI) {
		return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "goldfish_fb", Message: "Goldfish requires x86-64 direct Linux boot and exclusive use of the capturable display", Backend: b.ID()}}
	}
	if m.Architecture == "arm64" {
		if b.I486 || b.PCIISABridge {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "architecture", Message: "i486 and PCI ISA bridge options require x86", Backend: b.ID()}}
		}
		if b.NestedVMX {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "nested_vmx", Message: "nested VMX requires the native Linux x86 accelerator", Backend: b.ID()}}
		}
		if b.VirtioGPU {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "virtio_gpu", Message: "this option requires the x86-64 platform", Backend: b.ID()}}
		}
		if len(b.deviceSpecs()) != 0 {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "devices", Message: "PCI attachments require an x86 PC", Backend: b.ID()}}
		}
		if b.SB16 {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "sb16", Message: "ISA sound requires x86", Backend: b.ID()}}
		}
		if b.CPUFactory != nil {
			return []vmm.ValidationIssue{{Code: "cc.unsupported", Field: "architecture", Message: "alternate x86 CPU engines require x86_64", Backend: b.ID()}}
		}
		return b.validateARM64(m)
	}
	var issues []vmm.ValidationIssue
	add := func(field, message string) {
		issues = append(issues, vmm.ValidationIssue{Code: "cc.unsupported", Field: field, Message: message, Backend: b.ID()})
	}
	if b.PrivateAppleISA {
		add("private_apple_isa", "private Apple ISA requires the native ARM64 backend")
	}
	if b.I486 && (m.Architecture != "i386" || m.CPUs > 1 || m.Boot != nil || m.DarwinBoot != nil || b.UEFI) {
		add("cpu_model", "i486 requires a single-CPU i386 BIOS machine")
	}
	if b.NestedVMX && (m.Boot == nil || m.Architecture != "x86_64" || b.CPUFactory != nil || runtime.GOOS != "linux") {
		add("nested_vmx", "nested VMX requires Linux direct boot with the Linux native x86 accelerator")
	}
	if b.VirtioGPU && (m.Architecture != "x86_64" || (!b.UEFI && m.Boot == nil) || b.SVGA || b.GoldfishFB) {
		add("virtio_gpu", "virtio graphics requires x86-64 UEFI or direct Linux boot and exclusive use of the display")
	}
	if b.SVGA && (b.PCIDisplay || b.UEFI || m.DarwinBoot != nil) {
		add("svga", "SVGA II occupies the PCI display slot and requires BIOS boot")
	}
	if b.CPUFactory == nil && ((runtime.GOOS != "linux" && runtime.GOOS != "windows") || runtime.GOARCH != "amd64") {
		add("backend", "PC execution requires Linux/amd64 KVM or Windows/amd64 WHP")
	}
	if m.ARM64Platform != nil {
		add("platform", "ARM64 platforms require ARM64 execution")
	}
	if m.ARM64Boot != nil {
		add("boot", "ARM64 firmware requires arm64 architecture")
	}
	if b.IDEModel != "" && b.IDEModel != "synthetic" && b.IDEModel != "ich7-pata" {
		add("ide_model", "IDE model must be synthetic or ich7-pata")
	}
	if b.IDEModel == "ich7-pata" && !b.PCIIDE && !b.UEFI {
		add("ide_model", "ich7-pata requires PCI IDE")
	}
	if m.Boot != nil {
		if m.Architecture != "x86_64" || b.UEFI || m.DarwinBoot != nil {
			add("boot", "Linux direct boot requires x86_64 without another boot profile")
		}
		if err := m.Boot.Validate(); err != nil {
			add("boot", err.Error())
		}
	}
	if m.AMD64Boot != nil {
		if _, prepared := m.AMD64Boot.RAM.(preparedRAM); prepared && b.CPUFactory != nil {
			add("boot", "prepared AMD64 RAM requires the native cc accelerator")
		}
		if m.Architecture != "x86_64" || b.UEFI || m.CPUs != 1 || m.Boot != nil || m.DarwinBoot != nil || m.ARM64Boot != nil {
			add("boot", "AMD64 state boot requires a single x86_64 CPU without another boot profile")
		}
		if ram, ok := m.AMD64Boot.RAM.(*preparedRAMValue); ok && ram.sharedWorkers &&
			(len(m.Disks) != 0 || len(m.Networks) != 0 || b.USB || b.SB16 || b.HPET) {
			add("boot", "shared direct workers require a PIT-free handoff without asynchronous devices")
		}
		if err := m.AMD64Boot.Validate(m.Memory); err != nil {
			add("boot", err.Error())
		}
	}
	if m.DarwinBoot != nil {
		if len(m.Networks) != 0 {
			add("networks", "Darwin SMC and NE2000 require distinct I/O resources; networking is not supported in this profile")
		}
		if b.UEFI || m.Architecture != "x86_64" {
			add("boot", "Darwin direct boot requires x86_64 without UEFI image execution")
		}
		if err := m.DarwinBoot.Validate(); err != nil {
			add("boot", err.Error())
		}
	}
	if !b.P390 && (b.P390S370 || !b.P390Start.IsZero()) {
		add("p390", "mainframe CPU options require p390=True")
	}
	if len(b.deviceSpecs()) != 0 && (m.CPUs != 1 || b.UEFI || m.DarwinBoot != nil) {
		add("devices", "experimental PCI attachments require a single-CPU BIOS PC without direct Darwin boot")
	}
	if err := device.Validate(b.deviceSpecs(), device.Profile{Architecture: m.Architecture, CPUs: m.CPUs, UEFI: b.UEFI}, b.reservedPCISlots(m.Disks, m.Channels)); err != nil {
		add("devices", err.Error())
	}
	if b.SB16 && m.CPUs > 1 {
		add("sb16", "ISA audio currently requires a single CPU")
	}
	if b.USB && m.Architecture != "x86_64" {
		add("usb", "cc USB input requires x86_64")
	}
	if b.UEFI && m.Architecture != "x86_64" {
		add("architecture", "cc UEFI requires x86_64")
	}
	if b.OverlayLimit < 0 {
		add("overlay_limit", "snapshot overlay limit must be positive")
	}
	if b.CPUFactory == nil && !Available() {
		add("backend", "cc PC execution requires Linux/amd64 KVM or Windows/amd64 WHP")
	}
	if m.Architecture != "i386" && m.Architecture != "x86_64" {
		add("architecture", "cc PC supports i386 and x86_64")
	}
	if b.CPUFactory != nil && m.CPUs != 1 {
		add("cpus", "alternate software CPU engines require one CPU")
	}
	if m.CPUs < 1 || m.CPUs > 4 {
		add("cpus", "cc PC supports one to four CPUs")
	}
	if m.CPUs > 1 && ((!b.UEFI && m.Boot == nil) || m.Architecture != "x86_64" || m.DarwinBoot != nil) {
		add("cpus", "multiple CPUs require x86_64 UEFI or Linux direct boot")
	}
	maxMemory := int64(pciMemoryBase)
	if m.Architecture == "x86_64" {
		maxMemory = 8 << 30
		if b.UEFI {
			maxMemory = 16 << 30
		}
	}
	if m.Memory < 16<<20 || m.Memory > maxMemory || m.Memory%4096 != 0 {
		add("memory", fmt.Sprintf("memory must be page-aligned and between 16 MiB and %d GiB", maxMemory>>30))
	}
	usesVirtio := len(m.Disks) > 0 && m.Disks[0].Bus == "virtio"
	if !usesVirtio && (len(m.Disks) > 1 || len(m.Disks) == 0 && m.Boot == nil && m.AMD64Boot == nil) {
		add("disks", "cc PC requires one IDE or NVMe disk")
	}
	if usesVirtio && (m.Architecture != "x86_64" || m.Boot == nil || b.UEFI) {
		add("disks", "virtio disks require direct x86_64 Linux boot")
	}
	var virtioUnits [pcVirtioDiskCount]bool
	for i, d := range m.Disks {
		field := fmt.Sprintf("disks[%d]", i)
		if d.Device == nil {
			add(field, "disk device is required")
			continue
		}
		if usesVirtio {
			switch {
			case d.Bus != "virtio" || d.Media != "" && d.Media != "disk" || d.CHS != nil:
				add(field, "virtio disks require disk media without CHS geometry and cannot be mixed with IDE or NVMe")
			case d.Unit < 0 || d.Unit >= len(virtioUnits) || virtioUnits[d.Unit]:
				add(field, "virtio disk must use a unique unit in the range 0–7")
			default:
				virtioUnits[d.Unit] = true
			}
		} else if d.Bus != "" && d.Bus != "auto" && d.Bus != "ide" && d.Bus != "nvme" || d.Unit != 0 || d.Media != "" && d.Media != "disk" {
			add(field, "disk must use IDE or NVMe, unit zero and disk media")
		}
		if d.Bus == "nvme" && (!b.UEFI || m.Architecture != "x86_64" || b.PCIIDE || b.PIOOnly || b.IDEModel != "" && b.IDEModel != "synthetic" || d.CHS != nil) {
			add(field, "NVMe requires x86_64 UEFI without IDE options or CHS geometry")
		}
		g := d.Device.Geometry()
		if g.LogicalBlockSize != 512 || g.Size < 512 || g.Size%512 != 0 {
			add(field, "disk requires complete 512-byte sectors")
		}
		if d.CHS != nil {
			c := d.CHS
			if c.Cylinders < 1 || c.Cylinders > 1024 || c.Heads < 1 || c.Heads > 16 || c.Sectors < 1 || c.Sectors > 63 || int64(c.Cylinders*c.Heads*c.Sectors)*512-g.Size >= int64(c.Heads*c.Sectors)*512 {
				add(field+".chs", "invalid legacy ATA geometry")
			}
		}
		if !d.ReadOnly && !d.Snapshot && !d.Device.Capabilities().Writable {
			add(field, "writable disk or snapshot overlay is required")
		}
	}
	if len(m.Networks) > 1 {
		add("networks", "cc PC supports one Ethernet controller")
	}
	for _, network := range m.Networks {
		if network.Kind != "ethernet" || network.Switch == nil || network.MAC == [6]byte{} || network.MAC[0]&1 != 0 {
			add("networks", "Ethernet requires a switch and a unicast MAC")
		}
	}
	var legacyChannels, consoles int
	names := make(map[string]bool)
	for _, ch := range m.Channels {
		if ch.Name == "" || names[ch.Name] {
			add("channels", "each channel requires a unique nonempty name")
		}
		names[ch.Name] = true
		switch ch.Kind {
		case "serial", "shared-memory":
			legacyChannels++
		case "virtio-console":
			consoles++
		default:
			add("channels", "unsupported PC channel kind: "+ch.Kind)
		}
	}
	if legacyChannels > 1 {
		add("channels", "cc PC supports one shared-memory or COM1 serial channel")
	}
	if consoles > pcVirtioConsoleCount || consoles != 0 && (m.Boot == nil || m.Architecture != "x86_64" || b.UEFI) {
		add("channels", "PCI virtio consoles require direct x86-64 Linux boot and up to 32 ports")
	}
	if m.Display.Mode != "" && m.Display.Mode != "none" && m.Display.Mode != "capturable" {
		add("display", "cc PC supports headless VGA capture")
	}
	for _, required := range m.RequiredCapabilities {
		found := false
		for _, c := range b.Capabilities() {
			if c == required {
				found = true
			}
		}
		if !found {
			add("required_capabilities", "unsupported capability "+required)
		}
	}
	return issues
}

// pciEthernet reports whether the guest's Ethernet controller is the PCI
// e1000 rather than the ISA NE2000. ACPI platforms route the SCI through
// IRQ9, the NE2000's fixed line, so they use the PCI device on GSI 18.
func (b *Backend) pciEthernet(architecture string) bool {
	return b.hasACPI(architecture)
}

// hasACPI reports whether the platform installs ACPI tables.
func (b *Backend) hasACPI(architecture string) bool {
	return b.ACPI || b.PCIIDE || b.HPET || b.UEFI || architecture == "x86_64"
}

func (b *Backend) Start(ctx context.Context, m vmm.Machine) (vmm.Driver, error) {
	if issues := b.Validate(m); len(issues) != 0 {
		return nil, &vmm.Error{Code: vmm.ErrorInvalid, Message: "invalid cc machine", Detail: issues[0].Field + ": " + issues[0].Message}
	}
	m.Disks = append([]vmm.Disk(nil), m.Disks...)
	for i, disk := range m.Disks {
		if !disk.Snapshot {
			continue
		}
		limit := b.OverlayLimit
		if limit == 0 {
			limit = 256 << 20
		}
		overlay, err := blockstar.NewOverlayDevice(disk.Device, limit, blockstar.DefaultOverlayChunk)
		if err != nil {
			return nil, err
		}
		m.Disks[i].Device = overlay
	}
	if m.Architecture == "arm64" {
		return b.startARM64(ctx, m)
	}
	var disk vmm.Disk
	if len(m.Disks) != 0 && m.Disks[0].Bus != "virtio" {
		disk = m.Disks[0]
	}
	platform, err := b.newPlatform(ctx, m, disk)
	if err != nil {
		return nil, err
	}
	// Capture immutable configuration and the already-selected writable disk.
	// A reboot must not create a fresh snapshot overlay.
	options := *b
	rebuild := func() (*pc, error) { return options.newPlatform(ctx, m, disk) }
	return newRestartableDriverFor(ctx, platform, m.StartPaused, rebuild, b), nil
}

func (b *Backend) newPlatform(ctx context.Context, m vmm.Machine, disk vmm.Disk) (*pc, error) {
	var cpus []hypervisor.X86
	var err error
	var prepared *preparedRAMValue
	if m.AMD64Boot != nil {
		prepared, _ = m.AMD64Boot.RAM.(*preparedRAMValue)
	}
	if prepared != nil && prepared.sharedWorkers {
		var cpu hypervisor.X86
		cpu, err = prepared.newDirectCPU(ctx)
		if err == nil {
			cpus = []hypervisor.X86{cpu}
		}
	} else if b.CPUFactory != nil {
		var cpu hypervisor.X86
		cpu, err = b.CPUFactory(ctx)
		if err == nil {
			cpus = []hypervisor.X86{cpu}
		}
	} else {
		cpus, err = hypervisor.NewX86WithCPUs(ctx, m.CPUs)
	}
	if err != nil {
		return nil, err
	}
	cpu := cpus[0]
	if m.DarwinBoot != nil {
		err = configureDarwinCPU(cpu)
	} else if b.I486 {
		err = configure486DX(cpu)
	} else {
		for id, core := range cpus {
			if err = configurePCFeatures(core, m.Architecture == "x86_64", id, len(cpus), b.NestedVMX); err != nil {
				break
			}
		}
	}
	if err != nil {
		cpu.Close()
		return nil, err
	}
	lowMemory := min(uint64(m.Memory), uint64(pciMemoryBase))
	regions := []hypervisor.RAMRegion{{Address: 0, Offset: 0, Size: 0xa0000}, {Address: 0xc0000, Offset: 0xc0000, Size: lowMemory - 0xc0000}}
	if uint64(m.Memory) > lowMemory {
		regions = append(regions, hypervisor.RAMRegion{Address: highRAMBase, Offset: lowMemory, Size: uint64(m.Memory) - lowMemory})
	}
	regions = append(regions, hypervisor.RAMRegion{Address: ramfb.Address, Offset: uint64(m.Memory), Size: ramfb.Size})
	if b.UEFI {
		regions = append(regions, hypervisor.RAMRegion{
			Address: efiFramebufferAddress, Offset: uint64(m.Memory) + ramfb.Pixels, Size: efiFramebufferSize,
		})
	}
	total := uint64(m.Memory) + ramfb.Size
	for _, ch := range m.Channels {
		if ch.Kind != "shared-memory" {
			continue
		}
		regions = append(regions, hypervisor.RAMRegion{Address: channelAddress, Offset: total, Size: channelSize})
		total += channelSize
	}
	ram, err := cpu.MapRAMRegions(total, regions)
	if err != nil {
		cpu.Close()
		return nil, err
	}
	platform, err := newPCBoot(cpu, ram[:m.Memory], disk, time.Now, m.Boot == nil && m.DarwinBoot == nil && m.AMD64Boot == nil)
	if err != nil {
		cpu.Close()
		return nil, err
	}
	platform.cpus = cpus
	platform.isaBridge = b.PCIISABridge
	if b.SB16 {
		platform.sound = newSB16(platform.ram, cpu.SetIRQ)
	}
	platform.framebuffer = ram[m.Memory : uint64(m.Memory)+ramfb.Size]
	if b.GoldfishFB {
		platform.goldfishFB = &goldfish.Framebuffer{Width: 1280, Height: 720, Pixels: platform.inputMemory,
			IRQ: func(level bool) error { return cpu.SetIRQ(goldfishFBIRQ, level) }}
	}
	devicesOwned := false
	if b.VirtioGPU {
		if b.UEFI {
			platform.virtioGPU, err = hypervisor.NewVirtioGPU(virtioGPUAddress, virtioGPUSize, virtioGPUIRQ, 1280, 720, nvmeMemory{platform}, cpu)
		} else {
			err = platform.attachVirtioPCIGPU(b.VirGL)
		}
		if err != nil {
			cpu.Close()
			return nil, err
		}
		defer func() {
			if !devicesOwned {
				_ = platform.virtioGPU.Close()
			}
		}()
	}
	if disk.Bus == "nvme" {
		platform.nvme = newPCINVMe(platform)
		platform.nvme.controller.EnableAsyncIO(func() { _ = cpu.Cancel() })
	} else if disk.Device != nil && (b.PCIIDE || b.UEFI) {
		platform.pciIDE = newPCIIDE()
		if b.IDEModel == "ich7-pata" {
			platform.pciIDE = newICH7PATA()
		}
		platform.ide.dmaEnabled = !b.PIOOnly
		platform.ide.irq = platform.setIDEIRQ
	}
	if len(m.Disks) != 0 && m.Disks[0].Bus == "virtio" {
		if err = platform.attachVirtioDisks(m.Disks); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	if b.HPET {
		platform.hpet = newHPET(platform.now(), cpu.SetIRQ)
		if m.DarwinBoot != nil {
			if legacy, ok := cpu.(interface{ SetLegacyTimerReplacement(bool) error }); ok {
				platform.hpet.setLegacy = func(enabled bool) error {
					if err := legacy.SetLegacyTimerReplacement(enabled); err != nil {
						return err
					}
					if enabled && platform.rtcIRQ {
						if err := cpu.SetIRQ(8, false); err != nil {
							return err
						}
						platform.rtcIRQ = false
					}
					platform.rtcNext = time.Time{}
					return nil
				}
			}
		}
	}
	if m.DarwinBoot != nil {
		platform.smc = newSMC(m.DarwinBoot.SMCOSK)
	}
	if b.PCIDisplay || m.DarwinBoot != nil {
		platform.pciDisplay = newPCIDisplay()
	}
	if b.SVGA {
		platform.pciDisplay = newSVGAPCI()
		platform.svga = newSVGA(platform.framebuffer)
	}
	if b.USB || m.DarwinBoot != nil {
		platform.uhci = newUHCI(platform.inputMemory, cpu.SetIRQ)
	}
	if len(m.Networks) == 1 {
		network := m.Networks[0]
		port := network.Switch.Connect()
		defer func() {
			if err != nil {
				_ = port.Close()
			}
		}()
		if b.pciEthernet(m.Architecture) {
			platform.pciNIC = newE1000(port, network.MAC, platform.inputMemory, func(level bool) error { return cpu.SetIRQ(18, level) })
		} else {
			platform.nic = newNE2000(port, network.MAC, func(level bool) error { return cpu.SetIRQ(9, level) })
		}
	}
	for _, ch := range m.Channels {
		if ch.Kind == "virtio-console" {
			if err = platform.attachVirtioConsole(ch.Name); err != nil {
				cpu.Close()
				return nil, err
			}
			continue
		}
		platform.channelName = ch.Name
		platform.channelKind = ch.Kind
		if platform.channelKind == "serial" {
			platform.serial.Attached = true
			binary.LittleEndian.PutUint16(platform.ram[0x400:], 0x3f8)
			binary.LittleEndian.PutUint16(platform.ram[0x410:], binary.LittleEndian.Uint16(platform.ram[0x410:])|0x200)
			platform.ram[0x47c] = 1
		} else {
			platform.channelMemory = ram[uint64(m.Memory)+ramfb.Size:]
			copy(platform.channelMemory, []byte("TRCH\x01\x00\x00\x00"))
		}
	}
	platform.devices.Reserved = platform.deviceReservations
	platform.devices.SetIRQ = platform.setDeviceIRQ
	if err = platform.devices.Attach(b.deviceSpecs(), device.Profile{Architecture: m.Architecture, CPUs: m.CPUs, UEFI: b.UEFI}, b.reservedPCISlots(m.Disks, m.Channels)); err != nil {
		cpu.Close()
		return nil, err
	}
	defer func() {
		if !devicesOwned {
			_ = platform.devices.Close()
		}
	}()
	if !b.UEFI {
		platform.installPCIFirmware()
	}
	if b.hasACPI(m.Architecture) {
		if err = platform.installACPI(); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	binary.LittleEndian.PutUint32(platform.framebuffer, ramfb.Magic)
	if b.UEFI {
		if err = platform.installUEFI(); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	if m.DarwinBoot != nil {
		if err = platform.installDarwin(m.DarwinBoot); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	if m.Boot != nil {
		var format uint32
		if m.Display.Mode == "capturable" && !b.GoldfishFB {
			format = ramfb.FormatBGRX
			if b.LinuxRGB565 {
				format = ramfb.FormatRGB565
			}
		}
		if err = platform.installLinux(m.Boot, format); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	if m.AMD64Boot != nil {
		if prepared, ok := m.AMD64Boot.RAM.(*preparedRAMValue); ok && disk.Device == nil && len(m.Networks) == 0 && !b.USB && !b.SB16 {
			platform.runSlots = prepared.runSlots
			if dedicated, ok := cpu.(interface{ RunSlot() chan struct{} }); ok {
				platform.runSlots = dedicated.RunSlot()
				platform.runSlice = 100 * time.Millisecond
			}
		}
		if err = platform.installAMD64(m.AMD64Boot); err != nil {
			cpu.Close()
			return nil, err
		}
	}
	// Legacy firmware/DMA paths notify before lending mutable RAM spans;
	// UEFI service writes and GOP blits also notify at physical destinations.
	// The serial UART has no borrowed memory, unlike the shared-memory channel.
	if tracked, ok := cpu.(interface{ SetRAMWriteTracking(bool) }); ok {
		tracked.SetRAMWriteTracking(m.DarwinBoot == nil && platform.channelKind != "shared-memory")
	}
	devicesOwned = true
	return platform, nil
}
