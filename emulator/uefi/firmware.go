package uefi

import (
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/peimage"
	"github.com/tinyrange/trex/storage"
)

// Firmware serves 64-bit EFI calls for a caller-owned CPU. Memory addresses
// are guest addresses; Gate emits a four-byte architecture-specific call gate.
// Clock supplies elapsed ticks and their frequency, never host wall time.
type FirmwareOptions struct {
	// PhysicalMemory accesses firmware tables after the caller changes its page tables.
	PhysicalMemory cpu.Memory
	Options
	Memory       cpu.Memory
	Stall        func(time.Duration) error
	Architecture string
	Gate         func(address uint64) []byte
	Clock        func() (ticks, frequency uint64)
}

type Firmware struct {
	physical          cpu.Memory
	virtualMap        runtimeMap
	stall             func(time.Duration) error
	events            events
	graphics          *graphicsOutput
	simpleFS          *fileSystem
	pciRoot           uint64
	machine           *Machine
	entry             FirmwareEntry
	architecture      string
	applications      map[uint64]loadedApplication
	applicationReturn uint64
	protocolHandles   map[uint64]bool
}
type FirmwareEntry struct{ PC, Stack, ImageHandle, SystemTable, ReturnAddress, DeviceHandle uint64 }

func NewFirmware(image storage.Reader, opts FirmwareOptions) (*Firmware, error) {
	if opts.PhysicalMemory == nil {
		opts.PhysicalMemory = opts.Memory
	}
	o := opts.Options
	o.EventKinds = slices.Clone(o.EventKinds)
	o.Reservations = slices.Clone(o.Reservations)
	if o.StackSize == 0 {
		o.StackSize = 1 << 20
	}
	if o.ImagePath == "" {
		o.ImagePath = "\\EFI\\Boot\\BootX64.efi"
	}
	// External firmware owns no RAM allocation. Permit a sparse physical span
	// (including PCI holes); the supplied memory validates every access.
	if opts.Memory == nil || opts.Gate == nil || opts.Clock == nil || o.Memory < 16<<20 || o.Memory > 64<<30 || o.Memory%page != 0 || o.MemoryBase%page != 0 || o.MemoryBase > ^uint64(0)-o.Memory || o.StackSize%page != 0 || o.StackSize > o.Memory {
		return nil, fmt.Errorf("uefi: invalid external firmware memory or callbacks")
	}
	if image.Size() < 0 || uint64(image.Size()) > o.Memory {
		return nil, fmt.Errorf("uefi: image exceeds memory budget")
	}
	data := make([]byte, int(image.Size()))
	if _, err := io.ReadFull(io.NewSectionReader(image, 0, image.Size()), data); err != nil {
		return nil, err
	}
	pe, err := peimage.Parse(data, o.Memory)
	if err != nil {
		return nil, err
	}
	if pe.Architecture.PointerSize != 8 || pe.Architecture.Name != opts.Architecture {
		return nil, fmt.Errorf("uefi: expected %s EFI image, got %s", opts.Architecture, pe.Architecture.Name)
	}
	m := &Machine{ramBase: o.MemoryBase, opts: o, mapKey: 1, services: map[uint64]string{}, protocols: map[uint64]map[string]uint64{}, nextService: o.MemoryBase + 0x1000, firmwareMemory: opts.Memory, firmwareClock: opts.Clock}
	m.firmwareGate = func(address uint64) []byte {
		b := opts.Gate(address)
		if len(b) != 4 {
			m.err = fmt.Errorf("uefi: service gate must contain four bytes")
			return nil
		}
		return b
	}
	base, stack, err := m.loadImage(pe)
	if err != nil {
		return nil, err
	}
	m.put(m.returnAddress, m.firmwareGate(m.returnAddress))
	applicationReturn := m.gate(imageReturnGate)
	return &Firmware{
		machine: m, physical: opts.PhysicalMemory, stall: opts.Stall,
		entry:        FirmwareEntry{base + uint64(pe.EntryRVA), stack + o.StackSize, m.imageHandle, m.systemTable, m.returnAddress, m.ramBase + 0xb00},
		architecture: opts.Architecture, applications: make(map[uint64]loadedApplication), applicationReturn: applicationReturn,
		protocolHandles: make(map[uint64]bool),
	}, m.err
}
func (f *Firmware) Entry() FirmwareEntry { return f.entry }
func (f *Firmware) Service(address uint64) (string, bool) {
	name, ok := f.machine.services[address]
	return name, ok
}
func (f *Firmware) Call(address uint64, args [10]uint64) (uint64, error) {
	m := f.machine
	name, ok := m.services[address]
	if !ok {
		return 0, fmt.Errorf("uefi: unknown call gate %#x", address)
	}
	m.firmwarePC = address
	m.emit(Event{Kind: "service", Name: name, PC: address, Args: [8]uint64(args[:8])})
	if name == "ResetSystem" {
		// ResetSystem is non-returning. The machine owner must stop all CPUs
		// before replacing hardware; never return EFI_SUCCESS to the guest.
		if uint32(args[0]) > 2 {
			return 0, fmt.Errorf("uefi: unsupported platform reset type %d", uint32(args[0]))
		}
		return 0, &ResetRequest{Type: uint32(args[0])}
	}
	if name == "SetVirtualAddressMap" {
		return f.setVirtualAddressMap(args)
	}
	if name == "ConvertPointer" {
		if args[1] == 0 || args[0]&^uint64(1) != 0 {
			return invalidParameter, nil
		}
		p := m.read64(args[1])
		if p == 0 && args[0]&1 != 0 {
			return 0, m.err
		}
		v, ok := f.convertRuntimePointer(p)
		if !ok {
			return notFound, nil
		}
		m.u64(args[1], v)
		return 0, m.err
	}
	if name == "Stall" {
		if f.stall == nil || args[0] > uint64((1<<63-1)/int64(time.Microsecond)) {
			return unsupported, nil
		}
		return 0, f.advance(time.Duration(args[0]) * time.Microsecond)
	}
	if status, owned, err := f.eventCall(name, args); owned {
		if err != nil {
			return 0, fmt.Errorf("uefi %s: %w", name, err)
		}
		return status, nil
	}
	if name == "GOP.QueryMode" || name == "GOP.SetMode" || name == "GOP.Blt" {
		return f.graphicsCall(name, args)
	}
	var status uint64
	supported := true
	switch name {
	case "SimpleFS.OpenVolume", "File.Open", "File.Close", "File.Delete", "File.Read", "File.Write", "File.GetPosition", "File.SetPosition", "File.GetInfo", "File.SetInfo", "File.Flush":
		status = f.fileCall(name, args)
	case "PCIRoot.Configuration":
		if args[0] != f.pciRoot || args[1] == 0 || m.exited {
			status = invalidParameter
		} else {
			m.u64(args[1], f.pciRoot+256)
		}
	case "PCIRoot.Unsupported":
		status = unsupported
	case "LoadImage":
		status = f.loadApplication(args)
	case "UnloadImage":
		status = f.unloadApplication(args[0])
	case "StartImage":
		for _, result := range args[1:3] {
			if result != 0 {
				m.u64(result, 0)
			}
		}
	case "InstallMultipleProtocolInterfaces":
		status = f.updateProtocols(args, true)
	case "UninstallMultipleProtocolInterfaces":
		status = f.updateProtocols(args, false)
	default:
		status, supported = m.dispatch(name, [8]uint64(args[:8]))
	}
	if m.err != nil {
		return 0, fmt.Errorf("uefi %s: %w", name, m.err)
	}
	if !supported {
		return 0, fmt.Errorf("uefi: unsupported service %s args=%#x", name, args)
	}
	return status, nil
}
func (f *Firmware) ExitedBootServices() bool { return f.machine.exited }
func (f *Firmware) InstallConfigurationTable(identifier string, data []byte, memoryType uint32) (uint64, error) {
	return f.machine.InstallConfigurationTable(identifier, data, memoryType)
}

// AttachBlockDevice shares the caller's device, including its snapshot policy,
// with firmware and the eventual operating-system storage controller.
func (f *Firmware) AttachBlockDevice(device block.Device, opts BlockOptions) (uint64, error) {
	return f.machine.AttachDevice(device, opts)
}

// AttachDevice uses caller-owned backing directly, without another memory
// overlay. The caller must keep it alive until firmware and native execution
// stop. Such devices cannot participate in emulator checkpoints.
func (m *Machine) AttachDevice(device block.Device, opts BlockOptions) (uint64, error) {
	if device == nil {
		return 0, fmt.Errorf("uefi: nil block device")
	}
	g := device.Geometry()
	if g.Size <= 0 || g.LogicalBlockSize == 0 || g.Size%int64(g.LogicalBlockSize) != 0 {
		return 0, fmt.Errorf("uefi: invalid block geometry")
	}
	index := len(m.diskStores)
	m.diskStores = append(m.diskStores, diskStore{device: device})
	return m.attachEndpoint(blockEndpoint{Store: index, Size: g.Size, BlockSize: g.LogicalBlockSize, ReadOnly: opts.ReadOnly || !device.Capabilities().Writable}, opts.Handle, opts.DevicePath, false)
}
func (f *Firmware) AttachBlockPartition(parent uint64, offset, size int64, path []byte, handle uint64) (uint64, error) {
	return f.machine.AttachBlockPartition(parent, offset, size, path, handle)
}

// AllocateRuntimeMemory reserves pages whose EFI descriptor and runtime
// attribute survive ExitBootServices. The CPU owner supplies their contents.
func (f *Firmware) AllocateRuntimeMemory(size int, executable bool) (uint64, error) {
	if size <= 0 || f.machine.exited {
		return 0, fmt.Errorf("uefi: invalid runtime allocation")
	}
	typ := uint64(6)
	if executable {
		typ = 5
	}
	p := f.machine.allocate(1, typ, (uint64(size)+page-1)/page, ^uint64(0))
	if p == 0 {
		return 0, fmt.Errorf("uefi: out of runtime memory")
	}
	return p, nil
}
