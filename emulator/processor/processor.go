// Package processor exposes bounded instruction experiments independently of
// executable formats, operating-system APIs and host processes.
package processor

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"io"
	"net"
	"strings"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
	"github.com/tinyrange/trex/emulator/amd64"
	"github.com/tinyrange/trex/emulator/arm64"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/linux"
	"github.com/tinyrange/trex/emulator/m68k"
	"github.com/tinyrange/trex/emulator/macii"
	"github.com/tinyrange/trex/emulator/sparc"
	"github.com/tinyrange/trex/emulator/sun2"
	"github.com/tinyrange/trex/emulator/sun3"
	"github.com/tinyrange/trex/emulator/sun4"
	"github.com/tinyrange/trex/emulator/z8530"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm/ethernet"
	"go.starlark.net/starlark"
)

type value struct {
	bus    cpu.Memory
	cpu    cpu.Processor
	memory *cpu.AddressSpace
	plugin *starlark.Dict
	closed bool
	task   *linux.Task
	stdout boundedOutput
	stderr boundedOutput
	exit   *int
}

type boundedOutput struct{ buffer bytes.Buffer }

func (o *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > (1<<20)-o.buffer.Len() {
		return 0, fmt.Errorf("processor: Linux output exceeds 1 MiB")
	}
	return o.buffer.Write(data)
}

func (*value) String() string        { return "emulator.processor" }
func (*value) Type() string          { return "emulator.processor" }
func (*value) Freeze()               {}
func (*value) Truth() starlark.Bool  { return starlark.True }
func (*value) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable: emulator.processor") }

type serialObserver interface {
	SerialRegisters() (a, b [16]byte, master, pending byte)
}

type serialTraceObserver interface {
	RecentSerialRegisters() []z8530.RegisterAccess
}

// serialInput is a board whose console serial port accepts typed characters.
type serialInput interface {
	SerialInput([]byte)
}

type framebufferSource interface {
	Framebuffer() (*image.RGBA, error)
}

type viaObserver interface {
	VIARegisters() [2][16]byte
}

type adbInput interface {
	ADBStatus() (command byte, commands, replies uint64)
	KeyCode(code byte, down bool) error
	Mouse(dx, dy int, buttons byte) error
}

type pramSource interface{ PRAM() [256]byte }

func (v *value) AttrNames() []string {
	names := []string{"architecture", "plugin", "stdout", "stderr", "map", "memory_ranges", "read", "write", "get_register", "set_register", "run", "close"}
	if _, ok := v.bus.(serialObserver); ok {
		names = append(names, "serial_registers")
	}
	if _, ok := v.bus.(serialTraceObserver); ok {
		names = append(names, "serial_trace")
	}
	if _, ok := v.bus.(serialInput); ok {
		names = append(names, "serial_write")
	}
	if _, ok := v.bus.(framebufferSource); ok {
		names = append(names, "screenshot")
	}
	if _, ok := v.bus.(viaObserver); ok {
		names = append(names, "via_registers")
	}
	if _, ok := v.bus.(adbInput); ok {
		names = append(names, "adb_status", "key_code", "mouse")
	}
	if _, ok := v.bus.(pramSource); ok {
		names = append(names, "pram")
	}
	return names
}
func (v *value) Attr(name string) (starlark.Value, error) {
	if name == "plugin" {
		return v.plugin, nil
	}
	if name == "architecture" {
		if v.closed {
			return starlark.None, nil
		}
		return starlark.String(v.cpu.Architecture().Name), nil
	}
	switch name {
	case "serial_trace":
		if board, ok := v.bus.(serialTraceObserver); ok {
			trace := board.RecentSerialRegisters()
			result := make(starlark.Tuple, len(trace))
			for i, entry := range trace {
				result[i] = starlark.Tuple{starlark.MakeUint(uint(entry.Channel)), starlark.Bool(entry.Write), starlark.MakeUint(uint(entry.Register)), starlark.MakeUint(uint(entry.Value))}
			}
			return result, nil
		}
	case "serial_registers":
		if board, ok := v.bus.(serialObserver); ok {
			a, b, master, pending := board.SerialRegisters()
			return starfile.NewRecord(starlark.StringDict{"a": starlark.Bytes(a[:]), "b": starlark.Bytes(b[:]), "master": starlark.MakeUint(uint(master)), "pending": starlark.MakeUint(uint(pending))}), nil
		}
	case "via_registers":
		if board, ok := v.bus.(viaObserver); ok {
			regs := board.VIARegisters()
			return starlark.Tuple{starlark.Bytes(regs[0][:]), starlark.Bytes(regs[1][:])}, nil
		}
	case "adb_status":
		if board, ok := v.bus.(adbInput); ok {
			command, commands, replies := board.ADBStatus()
			return starfile.NewRecord(starlark.StringDict{
				"command": starlark.MakeUint(uint(command)), "commands": starlark.MakeUint64(commands), "replies": starlark.MakeUint64(replies),
			}), nil
		}
	case "pram":
		if board, ok := v.bus.(pramSource); ok {
			data := board.PRAM()
			return &starfile.Bytes{Name: "macintosh.pram", Data: data[:]}, nil
		}
	case "stdout":
		return starlark.Bytes(v.stdout.buffer.String()), nil
	case "stderr":
		return starlark.Bytes(v.stderr.buffer.String()), nil
	}
	for _, n := range v.AttrNames()[2:] {
		if n == name {
			return starlark.NewBuiltin("processor."+name, v.call), nil
		}
	}
	return nil, nil
}

func (v *value) call(_ *starlark.Thread, builtin *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	name := strings.TrimPrefix(builtin.Name(), "processor.")
	if name == "close" {
		if err := starlark.UnpackArgs(name, args, kwargs); err != nil {
			return nil, err
		}
		if v.task != nil {
			v.task.Close()
			v.task = nil
		}
		v.cpu, v.memory, v.bus, v.closed = nil, nil, nil, true
		return starlark.None, nil
	}
	if v.closed {
		return nil, fmt.Errorf("processor: context is closed")
	}
	switch name {
	case "key_code":
		var code int
		var down bool
		if err := starlark.UnpackArgs(name, args, kwargs, "code", &code, "down", &down); err != nil {
			return nil, err
		}
		if code < 0 || code >= 0x7f {
			return nil, fmt.Errorf("processor: invalid seven-bit ADB key code")
		}
		return starlark.None, v.bus.(adbInput).KeyCode(byte(code), down)
	case "mouse":
		var dx, dy, buttons int
		if err := starlark.UnpackArgs(name, args, kwargs, "dx", &dx, "dy", &dy, "buttons", &buttons); err != nil {
			return nil, err
		}
		if dx < -16384 || dx > 16384 || dy < -16384 || dy > 16384 || buttons < 0 || buttons > 3 {
			return nil, fmt.Errorf("processor: invalid ADB mouse delta or buttons")
		}
		return starlark.None, v.bus.(adbInput).Mouse(dx, dy, byte(buttons))
	case "screenshot":
		if err := starlark.UnpackArgs(name, args, kwargs); err != nil {
			return nil, err
		}
		board, ok := v.bus.(framebufferSource)
		if !ok {
			return nil, fmt.Errorf("processor: this board has no framebuffer")
		}
		frame, err := board.Framebuffer()
		if err != nil {
			return nil, err
		}
		var output bytes.Buffer
		if err := png.Encode(&output, frame); err != nil {
			return nil, err
		}
		return &starfile.Bytes{Name: "framebuffer.png", Data: output.Bytes()}, nil
	case "serial_write":
		var data starlark.Bytes
		if err := starlark.UnpackArgs(name, args, kwargs, "data", &data); err != nil {
			return nil, err
		}
		board, ok := v.bus.(serialInput)
		if !ok {
			return nil, fmt.Errorf("processor: this board has no console serial input")
		}
		board.SerialInput([]byte(data))
		return starlark.None, nil
	case "map":
		var address uint64
		var size int
		var data starlark.Value = starlark.None
		access := "rw"
		if err := starlark.UnpackArgs(name, args, kwargs, "address", &address, "size", &size, "data?", &data, "access?", &access); err != nil {
			return nil, err
		}
		if size < 1 || size > 64<<20 {
			return nil, fmt.Errorf("processor: mapping size must be 1..64 MiB")
		}
		var flags cpu.Access
		for _, ch := range access {
			switch ch {
			case 'r':
				flags |= cpu.Read
			case 'w':
				flags |= cpu.Write
			case 'x':
				flags |= cpu.Execute
			default:
				return nil, fmt.Errorf("processor: invalid memory permission")
			}
		}
		b := make([]byte, size)
		if data != starlark.None {
			switch data := data.(type) {
			case starlark.Bytes:
				if len(data) > size {
					return nil, fmt.Errorf("processor: initial bytes exceed mapping")
				}
				copy(b, data)
			case storage.Reader:
				if data.Size() < 0 || data.Size() > int64(size) {
					return nil, fmt.Errorf("processor: initial file exceeds mapping")
				}
				if _, err := io.ReadFull(io.NewSectionReader(data, 0, data.Size()), b[:data.Size()]); err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("processor: initial data must be bytes or file")
			}
		}
		var mapErr error
		if bus, ok := v.bus.(interface {
			MapMemory(*cpu.AddressSpace, uint64, []byte, cpu.Access) error
		}); ok {
			mapErr = bus.MapMemory(v.memory, address, b, flags)
		} else {
			mapErr = v.memory.Map(address, b, flags)
		}
		if err := mapErr; err != nil {
			return nil, err
		}
		return starlark.None, nil
	case "memory_ranges":
		if err := starlark.UnpackArgs(name, args, kwargs); err != nil {
			return nil, err
		}
		mappings := v.memory.Mappings()
		ranges := make([]starlark.Value, len(mappings))
		for i, m := range mappings {
			ranges[i] = starfile.NewRecord(starlark.StringDict{
				"address":  starlark.MakeUint64(m.Start),
				"size":     starlark.MakeUint64(m.Size),
				"readable": starlark.Bool(m.Access&cpu.Read != 0),
				"writable": starlark.Bool(m.Access&cpu.Write != 0),
				"execute":  starlark.Bool(m.Access&cpu.Execute != 0),
			})
		}
		return starlark.NewList(ranges), nil
	case "read":
		var address uint64
		var size int
		if err := starlark.UnpackArgs(name, args, kwargs, "address", &address, "size", &size); err != nil {
			return nil, err
		}
		if size < 0 || size > 1<<20 {
			return nil, fmt.Errorf("processor: read exceeds 1 MiB")
		}
		b := make([]byte, size)
		if err := v.bus.ReadMemory(address, b, cpu.Read); err != nil {
			return nil, err
		}
		return starlark.Bytes(b), nil
	case "write":
		var address uint64
		var data starlark.Bytes
		if err := starlark.UnpackArgs(name, args, kwargs, "address", &address, "data", &data); err != nil {
			return nil, err
		}
		if len(data) > 1<<20 {
			return nil, fmt.Errorf("processor: write exceeds 1 MiB")
		}
		if err := v.bus.WriteMemory(address, []byte(data)); err != nil {
			return nil, err
		}
		return starlark.None, nil
	case "get_register":
		var register string
		if err := starlark.UnpackArgs(name, args, kwargs, "name", &register); err != nil {
			return nil, err
		}
		n, err := v.cpu.Register(register)
		if err != nil {
			return nil, err
		}
		return starlark.MakeUint64(n), nil
	case "set_register":
		var register string
		var n uint64
		if err := starlark.UnpackArgs(name, args, kwargs, "name", &register, "value", &n); err != nil {
			return nil, err
		}
		if err := v.cpu.SetRegister(register, n); err != nil {
			return nil, err
		}
		return starlark.None, nil
	case "run":
		var maximum uint64
		var addresses *starlark.List
		var watch *starlark.List
		if err := starlark.UnpackArgs(name, args, kwargs, "maximum_steps", &maximum, "stop_at?", &addresses, "stop_on_write?", &watch); err != nil {
			return nil, err
		}
		if maximum == 0 || maximum > 10000000 || addresses != nil && addresses.Len() > 4096 {
			return nil, fmt.Errorf("processor: invalid execution/breakpoint bound")
		}
		stops := map[uint64]bool{}
		if addresses != nil {
			for i := 0; i < addresses.Len(); i++ {
				var address uint64
				if err := starlark.AsInt(addresses.Index(i), &address); err != nil {
					return nil, err
				}
				stops[address] = true
			}
		}
		result := func(reason, detail string, steps uint64) starlark.Value {
			var status starlark.Value = starlark.None
			if v.exit != nil {
				status = starlark.MakeInt(*v.exit)
			}
			return starfile.NewRecord(starlark.StringDict{
				"reason": starlark.String(reason), "detail": starlark.String(detail),
				"steps": starlark.MakeUint64(steps), "pc": starlark.MakeUint64(v.cpu.PC()), "exit_status": status,
			})
		}
		if v.exit != nil {
			return result("exit", "", 0), nil
		}
		var writeMatch bool
		var writer, watchedByte uint64
		if watch != nil {
			if watch.Len() != 2 {
				return nil, fmt.Errorf("processor: stop_on_write must be [address, size]")
			}
			var start, size uint64
			if err := starlark.AsInt(watch.Index(0), &start); err != nil {
				return nil, err
			}
			if err := starlark.AsInt(watch.Index(1), &size); err != nil {
				return nil, err
			}
			end := start + size
			if size == 0 || end < start {
				return nil, fmt.Errorf("processor: invalid write watch range")
			}
			v.memory.ObserveWrites(func(address uint64, data []byte) {
				if !writeMatch && address < end && address+uint64(len(data)) > start {
					writeMatch = true
					watchedByte = max(start, address)
				}
			})
			defer v.memory.ObserveWrites(nil)
		}
		for i := uint64(0); i < maximum; i++ {
			writer = v.cpu.PC()
			if stops[writer] {
				return result("breakpoint", "", i), nil
			}
			if v.task != nil {
				handled, exited, status, err := v.task.HandleSyscall()
				if err != nil {
					return result("fault", err.Error(), i), nil
				}
				if exited {
					v.exit = &status
					return result("exit", "", i+1), nil
				}
				if handled {
					if writeMatch {
						return result("write", fmt.Sprintf("%#x written by syscall at %#x", watchedByte, writer), i+1), nil
					}
					continue
				}
			}
			effect, err := v.cpu.Step(v.bus)
			if err != nil {
				return result("fault", err.Error(), i), nil
			}
			if writeMatch {
				return result("write", fmt.Sprintf("%#x written by instruction at %#x", watchedByte, writer), i+1), nil
			}
			if effect == cpu.Halt {
				return result("halt", "", i+1), nil
			}
		}
		if stops[v.cpu.PC()] {
			return result("breakpoint", "", maximum), nil
		}
		return result("budget", "instruction bound reached", maximum), nil
	}
	return nil, fmt.Errorf("processor: unknown method %s", name)
}

func attachMacPeripherals(bus *macii.Bus, adb, pram starlark.Value, board string) error {
	if adb != nil {
		rom, ok := adb.(storage.Reader)
		if !ok {
			return fmt.Errorf("processor: %s_adb_rom must be a file", board)
		}
		if err := bus.AttachADBFirmware(rom); err != nil {
			return err
		}
	}
	if pram != nil {
		data, ok := pram.(storage.Reader)
		if !ok {
			return fmt.Errorf("processor: %s_pram must be a file", board)
		}
		return bus.LoadPRAM(data)
	}
	return nil
}

func Builtin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	architecture := "arm64"
	memory := uint64(64 << 20)
	var linuxBreak uint64
	var disk, disk3, disk4, macIIROM, macIIDisk, macIIVideo, macIIADB, macIIPRAM starlark.Value
	var quadraROM, quadraDisk, quadraADB, quadraPRAM starlark.Value
	var lan starlark.Value
	mac := ""
	controller := ""
	if err := starlark.UnpackArgs("processor", args, kwargs, "architecture?", &architecture, "memory?", &memory, "linux_brk?", &linuxBreak, "sun2_disk?", &disk, "sun3_disk?", &disk3, "sun4_disk?", &disk4, "sun4_scsi?", &controller, "sun4_switch?", &lan, "sun4_mac?", &mac, "macintosh_ii_rom??", &macIIROM, "macintosh_ii_disk??", &macIIDisk, "macintosh_ii_video_rom??", &macIIVideo, "macintosh_ii_adb_rom??", &macIIADB, "macintosh_ii_pram??", &macIIPRAM, "quadra700_rom??", &quadraROM, "quadra700_disk??", &quadraDisk, "quadra700_adb_rom??", &quadraADB, "quadra700_pram??", &quadraPRAM); err != nil {
		return nil, err
	}
	if memory == 0 || memory > 1<<30 {
		return nil, fmt.Errorf("processor: invalid memory bound")
	}
	v := &value{memory: cpu.NewAddressSpace(memory), plugin: starlark.NewDict(0)}
	v.bus = v.memory
	if quadraROM == nil && (quadraDisk != nil || quadraADB != nil || quadraPRAM != nil) {
		return nil, fmt.Errorf("processor: Quadra 700 attachments require quadra700_rom")
	}
	if quadraROM != nil {
		rom, ok := quadraROM.(storage.Reader)
		if !ok || architecture != "m68040" || macIIROM != nil || macIIDisk != nil || macIIVideo != nil || macIIADB != nil || macIIPRAM != nil || disk != nil || disk3 != nil || disk4 != nil || controller != "" || lan != nil || mac != "" || linuxBreak != 0 {
			return nil, fmt.Errorf("processor: quadra700_rom requires a file and m68040 without another board")
		}
		var device block.Device
		if quadraDisk != nil {
			var err error
			device, err = blockstar.AsDevice(quadraDisk)
			if err != nil {
				return nil, err
			}
		}
		bus, err := macii.NewQuadra700Bus(v.memory, memory, rom, device)
		if err != nil {
			return nil, err
		}
		if err := attachMacPeripherals(bus, quadraADB, quadraPRAM, "quadra700"); err != nil {
			return nil, err
		}
		v.bus = bus
		v.cpu, err = bus.ResetCPU()
		if err != nil {
			return nil, err
		}
		if quadraADB != nil {
			return newMacDisplay(thread, v, bus)
		}
		return v, nil
	}
	if macIIROM == nil && (macIIDisk != nil || macIIVideo != nil || macIIADB != nil || macIIPRAM != nil) {
		return nil, fmt.Errorf("processor: Macintosh II attachments require macintosh_ii_rom")
	}
	if macIIROM != nil {
		if architecture != "m68020" || disk != nil || disk3 != nil || disk4 != nil || controller != "" || lan != nil || mac != "" || linuxBreak != 0 {
			return nil, fmt.Errorf("processor: macintosh_ii_rom requires m68020 and cannot be combined with other boards")
		}
		rom, ok := macIIROM.(storage.Reader)
		if !ok {
			return nil, fmt.Errorf("processor: macintosh_ii_rom must be a file")
		}
		var device block.Device
		if macIIDisk != nil && macIIDisk != starlark.None {
			var err error
			device, err = blockstar.AsDevice(macIIDisk)
			if err != nil {
				return nil, err
			}
		}
		var videoROM storage.Reader
		if macIIVideo != nil {
			var ok bool
			videoROM, ok = macIIVideo.(storage.Reader)
			if !ok {
				return nil, fmt.Errorf("processor: macintosh_ii_video_rom must be a file")
			}
		}
		bus, err := macii.NewBus(v.memory, memory, rom, device, videoROM)
		if err != nil {
			return nil, err
		}
		if err := attachMacPeripherals(bus, macIIADB, macIIPRAM, "macintosh_ii"); err != nil {
			return nil, err
		}
		v.bus = bus
		v.cpu, err = bus.ResetCPU()
		if err != nil {
			return nil, err
		}
		if macIIVideo != nil && macIIADB != nil {
			return newMacDisplay(thread, v, bus)
		}
		return v, nil
	}
	if disk != nil {
		if architecture != "m68010" {
			return nil, fmt.Errorf("processor: sun2_disk requires m68010")
		}
		device, err := blockstar.AsDevice(disk)
		if err != nil {
			return nil, err
		}
		bus, err := sun2.NewBus(v.memory, device, &v.stdout)
		if err != nil {
			return nil, err
		}
		v.bus = bus
	}
	if disk3 != nil {
		if architecture != "m68020" {
			return nil, fmt.Errorf("processor: sun3_disk requires m68020")
		}
		device, err := blockstar.AsDevice(disk3)
		if err != nil {
			return nil, err
		}
		v.bus, err = sun3.NewBus(v.memory, device, &v.stdout)
		if err != nil {
			return nil, err
		}
	}
	if controller != "" && disk4 == nil {
		return nil, fmt.Errorf("processor: sun4_scsi requires sun4_disk")
	}
	if disk4 != nil {
		if controller == "" {
			controller = "sc"
		}
		if architecture != "sparc" {
			return nil, fmt.Errorf("processor: sun4_disk requires sparc")
		}
		device, err := blockstar.AsDevice(disk4)
		if err != nil {
			return nil, err
		}
		bus, err := sun4.NewBus(v.memory, device, &v.stdout, controller)
		if err != nil {
			return nil, err
		}
		if lan != nil && lan != starlark.None {
			switcher, ok := lan.(interface{ ConnectEthernet() ethernet.Endpoint })
			if !ok {
				return nil, fmt.Errorf("processor: sun4_switch must be an Ethernet switch")
			}
			address, err := net.ParseMAC(mac)
			if err != nil || len(address) != 6 || address[0]&1 != 0 {
				return nil, fmt.Errorf("processor: sun4_mac must be a unicast Ethernet address")
			}
			bus.AttachEthernet(switcher.ConnectEthernet(), [6]byte(address))
		} else if mac != "" {
			return nil, fmt.Errorf("processor: sun4_mac requires sun4_switch")
		}
		v.bus = bus
	}
	if linuxBreak != 0 {
		if architecture != "amd64" {
			return nil, fmt.Errorf("processor: linux_brk requires amd64")
		}
		task, err := linux.NewTask(v.memory, linuxBreak, linux.Config{MaxMemory: memory, Stdout: &v.stdout, Stderr: &v.stderr})
		if err != nil {
			return nil, err
		}
		v.task, v.cpu = task, task.CPU()
		return v, nil
	}
	switch architecture {
	case "sparc":
		v.cpu = sparc.New()
	case "m68020":
		v.cpu = m68k.New68020()
	case "m68040":
		v.cpu = m68k.New68040()
	case "m68010":
		v.cpu = m68k.New()
	case "arm64":
		v.cpu = arm64.New()
	case "amd64":
		v.cpu = &amd64.CPU{}
	default:
		return nil, fmt.Errorf("processor: unsupported architecture %q", architecture)
	}
	return v, nil
}
