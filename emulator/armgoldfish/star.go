package armgoldfish

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"sync"

	blockstar "github.com/tinyrange/trex/block/star"
	channelstar "github.com/tinyrange/trex/channel/star"
	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm/goldfish"
	"github.com/tinyrange/trex/vmm/ramfb"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

func NANDImageBuiltin(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value = starlark.None
	var capacity int64
	g := goldfish.NANDGeometry{PageSize: 2048, SpareSize: 64, PagesPerBlock: 64}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "capacity", &capacity, "factory?", &source,
		"page_size?", &g.PageSize, "spare_size?", &g.SpareSize, "pages_per_block?", &g.PagesPerBlock); err != nil {
		return nil, err
	}
	var reader storage.Reader
	if source != starlark.None {
		var ok bool
		reader, ok = source.(storage.Reader)
		if !ok {
			return nil, fmt.Errorf("%s: factory must be a file", fn.Name())
		}
	}
	image, err := goldfish.NANDImage(reader, capacity, g)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("packed NAND volume", image), nil
}

func MachineBuiltin(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var kernel, initrd starfile.File
	var bankValues *starlark.Dict
	o := Options{Memory: 128 << 20}
	g := goldfish.NANDGeometry{PageSize: 2048, SpareSize: 64, PagesPerBlock: 64}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "kernel", &kernel, "initrd", &initrd, "banks", &bankValues,
		"memory?", &o.Memory, "command_line?", &o.CommandLine, "page_size?", &g.PageSize,
		"spare_size?", &g.SpareSize, "pages_per_block?", &g.PagesPerBlock); err != nil {
		return nil, err
	}
	o.Kernel, o.Initrd = kernel, initrd
	for _, pair := range bankValues.Items() {
		name, isName := starlark.AsString(pair[0])
		device, err := blockstar.AsDevice(pair[1])
		if !isName || err != nil {
			return nil, fmt.Errorf("%s: bank dictionary must map names to block devices", fn.Name())
		}
		o.Banks = append(o.Banks, goldfish.NANDBank{Name: name, Device: device, Geometry: g})
	}
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	m, err := New(o)
	if err != nil {
		return nil, err
	}
	v := &machineValue{m: m, ctx: resources.Context()}
	v.unregister, err = resources.Add(v)
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return v, nil
}

type machineValue struct {
	mu         sync.Mutex
	m          *Machine
	ctx        context.Context
	unregister func()
}

func (v *machineValue) Close() error {
	v.mu.Lock()
	m, unregister := v.m, v.unregister
	v.m, v.unregister = nil, nil
	v.mu.Unlock()
	if unregister != nil {
		unregister()
	}
	if m != nil {
		return m.Close()
	}
	return nil
}

func (*machineValue) String() string        { return "<ARM Goldfish machine>" }
func (*machineValue) Type() string          { return "arm_goldfish_machine" }
func (*machineValue) Truth() starlark.Bool  { return starlark.True }
func (*machineValue) Freeze()               {}
func (*machineValue) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable: arm_goldfish_machine") }
func (*machineValue) AttrNames() []string {
	return []string{"close", "key", "read_ram", "registers", "run", "screenshot", "serial"}
}

func (v *machineValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "close", "key", "read_ram", "registers", "run", "screenshot", "serial":
		return starlark.NewBuiltin(name, v.call), nil
	}
	return nil, nil
}

func (v *machineValue) call(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if fn.Name() == "close" {
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs); err != nil {
			return nil, err
		}
		return starlark.None, v.Close()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil {
		return nil, fmt.Errorf("ARM Goldfish: machine closed")
	}
	if fn.Name() == "key" {
		var code uint32
		var down bool
		if err := starlark.UnpackArgs("key", args, kwargs, "code", &code, "down", &down); err != nil {
			return nil, err
		}
		return starlark.None, v.m.Key(code, down)
	}
	if fn.Name() == "read_ram" {
		var address, size uint64
		if err := starlark.UnpackArgs("read_ram", args, kwargs, "address", &address, "size", &size); err != nil {
			return nil, err
		}
		ram := v.m.ram
		if address > uint64(len(ram)) || size > uint64(len(ram))-address || size > 16<<20 {
			return nil, fmt.Errorf("ARM Goldfish: RAM read outside range")
		}
		return starlark.Bytes(ram[address : address+size]), nil
	}
	if fn.Name() == "run" {
		var steps uint64
		if err := starlark.UnpackArgs("run", args, kwargs, "steps", &steps); err != nil {
			return nil, err
		}
		r := v.m.Run(v.ctx, steps)
		return starlarkstruct.FromStringDict(starlark.String("arm_stop"), starlark.StringDict{
			"reason": starlark.String(r.Reason), "steps": starlark.MakeUint64(r.Steps),
			"pc": starlark.MakeUint64(uint64(r.PC)), "cpsr": starlark.MakeUint64(uint64(r.CPSR)),
			"detail": starlark.String(r.Detail),
		}), nil
	}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs); err != nil {
		return nil, err
	}
	switch fn.Name() {
	case "serial":
		return channelstar.New("arm-goldfish:serial", v.m.Serial()), nil
	case "registers":
		registers := make(starlark.Tuple, len(v.m.CPU.R))
		for i, reg := range v.m.CPU.R {
			registers[i] = starlark.MakeUint64(uint64(reg))
		}
		return registers, nil
	case "screenshot":
		frame := make([]byte, ramfb.Pixels+int(v.m.fb.Width*v.m.fb.Height)*2)
		if !v.m.Scanout(frame) {
			return starlark.None, nil
		}
		img, err := ramfb.Capture(frame)
		if err != nil {
			return nil, err
		}
		var out bytes.Buffer
		if err := png.Encode(&out, img); err != nil {
			return nil, err
		}
		return &starfile.Bytes{Data: out.Bytes()}, nil
	}
	return nil, fmt.Errorf("ARM Goldfish: invalid operation %q", fn.Name())
}
