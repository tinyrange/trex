// Package emulator selects an instruction backend while keeping the existing
// x86 constructor available for callers that explicitly require PE32.
package emulator

import (
	"bytes"
	"debug/pe"
	"fmt"

	binaryapi "github.com/tinyrange/trex/binary"
	"github.com/tinyrange/trex/emulator/armgoldfish"
	"github.com/tinyrange/trex/emulator/machine"
	"github.com/tinyrange/trex/emulator/pdp10"
	"github.com/tinyrange/trex/emulator/pdp11"
	"github.com/tinyrange/trex/emulator/power"
	"github.com/tinyrange/trex/emulator/processor"
	"github.com/tinyrange/trex/emulator/r3000"
	"github.com/tinyrange/trex/emulator/s390"
	"github.com/tinyrange/trex/emulator/shell"
	"github.com/tinyrange/trex/emulator/sun386i"
	"github.com/tinyrange/trex/emulator/uefi"
	"github.com/tinyrange/trex/emulator/vax"
	"github.com/tinyrange/trex/emulator/x86"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

func Builtins() starlark.StringDict {
	values := x86.Builtins()
	shellValues := shell.StarBuiltins()
	shellValues["date"] = starlark.NewBuiltin("date", dateCommand)
	shellValues["uname"] = starlark.NewBuiltin("uname", unameCommand)
	values["shell"] = &starlarkstruct.Module{Name: "shell", Members: shellValues}
	values["linux"] = starlark.NewBuiltin("linux", linuxCommand)
	values["machine"] = starlark.NewBuiltin("machine", Builtin)
	values["processor"] = starlark.NewBuiltin("processor", processor.Builtin)
	values["uefi"] = starlark.NewBuiltin("uefi", uefi.Builtin)
	values["s390"] = starlark.NewBuiltin("s390", s390.Builtin)
	values["sun386i"] = starlark.NewBuiltin("sun386i", sun386i.Builtin)
	values["power"] = starlark.NewBuiltin("power", power.Builtin)
	values["pdp11"] = starlark.NewBuiltin("pdp11", pdp11.Builtin)
	values["vax"] = starlark.NewBuiltin("vax", vax.Builtin)
	values["pdp10"] = starlark.NewBuiltin("pdp10", pdp10.Builtin)
	values["r3000"] = starlark.NewBuiltin("r3000", r3000.Builtin)
	values["ip24"] = starlark.NewBuiltin("ip24", r3000.IP24Builtin)
	values["arm_goldfish"] = starlark.NewBuiltin("arm_goldfish", armgoldfish.MachineBuiltin)
	values["goldfish_nand_image"] = starlark.NewBuiltin("goldfish_nand_image", armgoldfish.NANDImageBuiltin)
	values["ip12"] = starlark.NewBuiltin("ip12", r3000.IP12Builtin)
	return values
}

func Builtin(thread *starlark.Thread, builtin *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	architecture := "auto"
	image := starlark.Value(starlark.None)
	if len(args) > 0 {
		image = args[0]
	}
	filtered := make([]starlark.Tuple, 0, len(kwargs))
	seen := false
	for _, item := range kwargs {
		if item[0] == starlark.String("architecture") {
			if seen {
				return nil, fmt.Errorf("machine: duplicate architecture")
			}
			seen = true
			var ok bool
			architecture, ok = starlark.AsString(item[1])
			if !ok {
				return nil, fmt.Errorf("machine: architecture must be a string")
			}
		} else {
			if item[0] == starlark.String("image") {
				image = item[1]
			}
			filtered = append(filtered, item)
		}
	}
	if architecture == "auto" {
		architecture = "x86"
		if image != starlark.None {
			data, err := binaryapi.BytesForValue(image)
			if err != nil {
				return nil, err
			}
			file, err := pe.NewFile(bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			defer file.Close()
			switch file.Machine {
			case pe.IMAGE_FILE_MACHINE_I386:
				architecture = "x86"
			case pe.IMAGE_FILE_MACHINE_AMD64:
				architecture = "amd64"
			default:
				return nil, fmt.Errorf("machine: unsupported PE machine %#x", file.Machine)
			}
		}
	}
	switch architecture {
	case "x86":
		return x86.Builtin(thread, builtin, args, filtered)
	case "amd64":
		return machine.Builtin(thread, builtin, args, filtered)
	default:
		return nil, fmt.Errorf("machine: unsupported architecture %q", architecture)
	}
}
