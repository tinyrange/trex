package sun386i

import (
	"bytes"
	"context"
	"fmt"
	"time"

	blockstar "github.com/tinyrange/trex/block/star"
	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/memory"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func BootCCBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var marker string
	timeout := 120
	if err := starlark.UnpackArgs("cc.boot_sun386i", args, kwargs, "disk", &source, "until", &marker, "timeout?", &timeout); err != nil {
		return nil, err
	}
	disk, err := blockstar.AsDevice(source)
	if err != nil {
		return nil, err
	}
	if marker == "" || timeout <= 0 || timeout > 3600 {
		return nil, fmt.Errorf("expected nonempty console marker and timeout in 1..3600 seconds")
	}
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(resources.Context(), time.Duration(timeout)*time.Second)
	defer cancel()
	m, err := BootCC(ctx, disk, marker)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"console": starlark.String(m.console.String()), "ram": &starfile.Bytes{Name: "Sun386i RAM", Data: m.ram}}), nil
}

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs("sun386i", args, kwargs, "disk", &source); err != nil {
		return nil, err
	}
	disk, err := blockstar.AsDevice(source)
	if err != nil {
		return nil, err
	}
	m, err := New(disk)
	if err != nil {
		return nil, err
	}
	methods := starlark.StringDict{}
	methods["run"] = starlark.NewBuiltin("sun386i.run", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var budget, stop, end uint64
		var stopOnFault bool
		if err := starlark.UnpackArgs("run", args, kwargs, "budget", &budget, "stop_at?", &stop, "stop_on_fault?", &stopOnFault, "stop_end?", &end); err != nil {
			return nil, err
		}
		if budget == 0 {
			return nil, fmt.Errorf("sun386i: expected positive instruction budget")
		}
		if end != 0 && end <= stop {
			return nil, fmt.Errorf("sun386i: breakpoint interval is empty")
		}
		reason, detail := "budget", ""
		faults := m.System.FaultCount
		var instruction, previous uint64
		for i := uint64(0); i < budget; i++ {
			instruction = m.CPU.PC
			if (stop != 0 && instruction == stop) || (end != 0 && instruction >= stop && instruction < end) {
				reason = "breakpoint"
				break
			}
			previous = instruction
			if err := m.Step(); err != nil {
				reason, detail = "stopped", err.Error()
				break
			}
			if stopOnFault && m.System.FaultCount != faults {
				reason = "page_fault"
				break
			}
		}
		regs := starlark.StringDict{}
		for index, name := range []string{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"} {
			regs[name] = starlark.MakeUint64(m.CPU.R[index])
		}
		return starfile.NewRecord(starlark.StringDict{
			"registers":   starfile.NewRecord(regs),
			"previous_pc": starlark.MakeUint64(previous),
			"cpl":         starlark.MakeInt(int(m.System.CPL)),
			"instruction": starlark.MakeUint64(instruction),
			"cr3":         starlark.MakeUint64(m.System.CR[3]),
			"cr0":         starlark.MakeUint64(m.System.CR[0]),
			"reason":      starlark.String(reason),
			"detail":      starlark.String(detail),
			"pc":          starlark.MakeUint64(m.CPU.PC),
			"cr2":         starlark.MakeUint64(m.System.CR[2]),
			"esp":         starlark.MakeUint64(m.CPU.R[4]),
			"console":     starlark.String(m.console.String()),
			"retired":     starlark.MakeUint64(m.CPU.Retired),
		}), nil
	})
	methods["scsi_state"] = starlark.NewBuiltin("sun386i.scsi_state", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs("scsi_state", args, kwargs); err != nil {
			return nil, err
		}
		const line = 7
		d, b := m.dmaChannels[line], m.dma[line/4]
		return starfile.NewRecord(starlark.StringDict{
			"registers": starlark.Bytes(m.scsi.Registers[:]), "aux": starlark.MakeInt(int(m.scsi.Port(m, false, 0, false))),
			"remaining":  starlark.MakeInt(m.scsi.Remaining()),
			"dma_target": starlark.MakeUint64(uint64(d.target)), "dma_requester": starlark.MakeUint64(uint64(d.requester)),
			"dma_count": starlark.MakeUint64(uint64(d.count)), "dma_mask": starlark.MakeInt(int(b.mask)),
			"dma_mode": starlark.MakeInt(int(b.mode[line%4])), "dma_mode2": starlark.MakeInt(int(b.modeII[line%4])),
			"dma_bus":      starlark.MakeInt(int(b.busSize[line%4])),
			"dma_chaining": starlark.MakeInt(int(b.chaining[line%4])),
			"dma_command":  starlark.MakeInt(int(b.commandI)),
		}), nil
	})
	// Inspect RAM without setting page-table A/D bits or touching device ports.
	methods["read_virtual"] = starlark.NewBuiltin("sun386i.read_virtual", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var address uint64
		var size int
		if err := starlark.UnpackArgs("read_virtual", args, kwargs, "address", &address, "size", &size); err != nil {
			return nil, err
		}
		if size < 0 || size > 65536 {
			return nil, fmt.Errorf("sun386i: read size outside 0..65536")
		}
		ram := bytes.NewReader(m.ram)
		if m.System.CR[0]&(1<<31) == 0 {
			data, err := memory.Read(ram, address, size)
			return starlark.Bytes(data), err
		}
		physical, err := memory.NewPhysical(ram, nil)
		if err != nil {
			return nil, err
		}
		space, err := memory.NewX86(physical, m.System.CR[3], false)
		if err != nil {
			return nil, err
		}
		data, err := memory.Read(space, address, size)
		return starlark.Bytes(data), err
	})
	methods["read_physical"] = starlark.NewBuiltin("sun386i.read_physical", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var address uint64
		var size int
		if err := starlark.UnpackArgs("read_physical", args, kwargs, "address", &address, "size", &size); err != nil {
			return nil, err
		}
		if size < 0 || size > 65536 {
			return nil, fmt.Errorf("sun386i: read size outside 0..65536")
		}
		b, err := m.memory(address, size)
		if err != nil {
			return nil, err
		}
		return starlark.Bytes(b), nil
	})
	return starfile.NewRecord(methods), nil
}
