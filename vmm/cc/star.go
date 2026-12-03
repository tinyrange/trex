package cc

import (
	"fmt"
	"math"
	"runtime"
	"time"

	"github.com/tinyrange/trex/emulator/sun386i"
	"github.com/tinyrange/trex/vmm"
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
	return starlark.StringDict{"boot_sun386i": starlark.NewBuiltin("cc.boot_sun386i", sun386i.BootCCBuiltin), "prepare_ram": starlark.NewBuiltin("cc.prepare_ram", prepareRAMBuiltin), "kernel_symbol": starlark.NewBuiltin("cc.kernel_symbol", kernelSymbolBuiltin), "boot_bsd": starlark.NewBuiltin("cc.boot_bsd", bsdBootBuiltin), "backend": starlark.NewBuiltin("cc.backend", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		acpi, pciIDE, pciDisplay, hpet, uefi, usb := false, false, false, false, false, false
		virtioGPU, nestedVMX := false, false
		isaBridge := false
		ideDMA := true
		sb16 := false
		privateAppleISA := false
		ideModel := "synthetic"
		cpuModel := "default"
		overlayLimit := int64(256 << 20)
		runTimeoutValue := starlark.Value(starlark.Float(30))
		if err := starlark.UnpackArgs("cc.backend", args, kwargs, "acpi?", &acpi, "uefi?", &uefi, "usb?", &usb, "sb16?", &sb16, "hpet?", &hpet, "pci_ide?", &pciIDE, "pci_display?", &pciDisplay, "virtio_gpu?", &virtioGPU, "ide_model?", &ideModel, "ide_dma?", &ideDMA, "overlay_limit?", &overlayLimit, "run_timeout?", &runTimeoutValue, "private_apple_isa?", &privateAppleISA, "nested_vmx?", &nestedVMX, "cpu_model?", &cpuModel, "pci_isa_bridge?", &isaBridge); err != nil {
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
		return &Backend{PCIISABridge: isaBridge, I486: cpuModel == "i486", PrivateAppleISA: privateAppleISA, NestedVMX: nestedVMX, RunTimeout: time.Duration(runTimeout * float64(time.Second)), UEFI: uefi, USB: usb, SB16: sb16, ACPI: acpi, HPET: hpet, PCIIDE: pciIDE, PCIDisplay: pciDisplay, VirtioGPU: virtioGPU, IDEModel: ideModel, PIOOnly: !ideDMA, OverlayLimit: overlayLimit}, nil
	})}
}
