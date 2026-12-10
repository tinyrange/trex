package cc

import (
	"fmt"
	"math"
	"runtime"
	"time"

	"github.com/tinyrange/trex/emulator/sun386i"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/device"
	"go.starlark.net/starlark"
)

func (b *Backend) String() string {
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		return "<cc.backend arm64 hvf>"
	}
	if b.UEFI {
		return "<cc.backend uefi pc>"
	}
	return "<cc.backend bios pc>"
}
func (b *Backend) Type() string            { return "vmm_backend" }
func (b *Backend) Freeze()                 {}
func (b *Backend) Truth() starlark.Bool    { return starlark.True }
func (b *Backend) Hash() (uint32, error)   { return 0, fmt.Errorf("unhashable: cc backend") }
func (b *Backend) VMMBackend() vmm.Backend { return b }
func Builtins() starlark.StringDict {
	return starlark.StringDict{"p390": starlark.NewBuiltin("cc.p390", p390Builtin), "boot_sun386i": starlark.NewBuiltin("cc.boot_sun386i", sun386i.BootCCBuiltin), "prepare_ram": starlark.NewBuiltin("cc.prepare_ram", prepareRAMBuiltin), "kernel_symbol": starlark.NewBuiltin("cc.kernel_symbol", kernelSymbolBuiltin), "boot_bsd": starlark.NewBuiltin("cc.boot_bsd", bsdBootBuiltin), "backend": starlark.NewBuiltin("cc.backend", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		acpi, pciIDE, pciDisplay, hpet, uefi, usb := false, false, false, false, false, false
		virtioGPU, nestedVMX, svga := false, false, false
		linuxRGB565, goldfishFB, virgl := false, false, false
		isaBridge := false
		ideDMA := true
		sb16 := false
		devices := starlark.Value(starlark.Tuple{})
		p390 := false
		p390S370 := false
		p390Start := ""
		privateAppleISA := false
		ideModel := "synthetic"
		cpuModel := "default"
		overlayLimit := int64(256 << 20)
		runTimeoutValue := starlark.Value(starlark.Float(30))
		if err := starlark.UnpackArgs("cc.backend", args, kwargs, "acpi?", &acpi, "uefi?", &uefi, "usb?", &usb, "sb16?", &sb16, "hpet?", &hpet, "pci_ide?", &pciIDE, "pci_display?", &pciDisplay, "virtio_gpu?", &virtioGPU, "ide_model?", &ideModel, "ide_dma?", &ideDMA, "overlay_limit?", &overlayLimit, "run_timeout?", &runTimeoutValue, "private_apple_isa?", &privateAppleISA, "nested_vmx?", &nestedVMX, "cpu_model?", &cpuModel, "pci_isa_bridge?", &isaBridge, "p390?", &p390, "p390_s370?", &p390S370, "p390_start?", &p390Start, "devices?", &devices, "svga?", &svga, "linux_rgb565?", &linuxRGB565, "goldfish_fb?", &goldfishFB, "virgl?", &virgl); err != nil {
			return nil, err
		}
		if cpuModel != "default" && cpuModel != "i486" {
			return nil, fmt.Errorf("unsupported cc CPU model %q", cpuModel)
		}
		if overlayLimit <= 0 {
			return nil, fmt.Errorf("cc.backend: overlay_limit must be positive")
		}
		runTimeout, number := starlark.AsFloat(runTimeoutValue)
		if !number || math.IsNaN(runTimeout) || math.IsInf(runTimeout, 0) || runTimeout <= 0 || runTimeout > 86400 {
			return nil, fmt.Errorf("cc.backend: run_timeout must be positive and at most 24 hours")
		}
		var epoch time.Time
		if p390Start != "" {
			var err error
			epoch, err = time.Parse(time.RFC3339, p390Start)
			if err != nil {
				return nil, fmt.Errorf("cc.backend: invalid p390_start: %w", err)
			}
		}
		if !p390 && (p390S370 || p390Start != "") {
			return nil, fmt.Errorf("cc.backend: mainframe CPU options require p390=True")
		}
		var specs []device.Spec
		iterable, ok := devices.(starlark.Iterable)
		if !ok {
			return nil, fmt.Errorf("cc.backend: devices must be iterable")
		}
		iter := iterable.Iterate()
		defer iter.Done()
		var value starlark.Value
		for iter.Next(&value) {
			d, ok := value.(PCIDeviceValue)
			if !ok {
				return nil, fmt.Errorf("cc.backend: expected pci_device, got %s", value.Type())
			}
			specs = append(specs, d.PCIDeviceSpec())
			if len(specs) > 256 {
				return nil, fmt.Errorf("cc.backend: too many devices")
			}
		}
		backend := &Backend{PCIISABridge: isaBridge, I486: cpuModel == "i486", NestedVMX: nestedVMX, VirtioGPU: virtioGPU, VirGL: virgl, Devices: specs, P390S370: p390S370, P390Start: epoch, PrivateAppleISA: privateAppleISA, RunTimeout: time.Duration(runTimeout * float64(time.Second)), UEFI: uefi, USB: usb, SB16: sb16, P390: p390, ACPI: acpi, HPET: hpet, PCIIDE: pciIDE, PCIDisplay: pciDisplay, SVGA: svga, LinuxRGB565: linuxRGB565, GoldfishFB: goldfishFB, IDEModel: ideModel, PIOOnly: !ideDMA, OverlayLimit: overlayLimit}
		if err := device.Validate(backend.deviceSpecs(), device.Profile{}, backend.reservedPCISlots(nil, nil)); err != nil {
			return nil, err
		}
		return backend, nil
	})}
}
