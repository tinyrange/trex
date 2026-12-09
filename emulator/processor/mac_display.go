package processor

import (
	"context"
	"fmt"
	"image"
	"math"
	"sync"

	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/macii"
	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
)

const macDisplaySlice = 250000

// macDisplay owns the same processor exposed to Starlark before the display
// starts running. All guest state remains behind one lock while interactive.
type macDisplay struct {
	*value
	board      *macii.Bus
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	unregister func()
	started    bool
	stop       error
}

func newMacDisplay(thread *starlark.Thread, v *value, board *macii.Bus) (*macDisplay, error) {
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(resources.Context())
	display := &macDisplay{value: v, board: board, ctx: ctx, cancel: cancel}
	display.unregister, err = resources.Add(display)
	if err != nil {
		cancel()
		return nil, err
	}
	return display, nil
}

func (d *macDisplay) AttrNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append(d.value.AttrNames(), "status")
}

func (d *macDisplay) Attr(name string) (starlark.Value, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch name {
	case "status":
		if d.value.closed {
			return starlark.String("stopped"), nil
		}
		if d.stop != nil {
			return nil, d.stop
		}
		return starlark.String("running"), nil
	case "close":
		return starlark.NewBuiltin("processor.close", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs("close", args, kwargs); err != nil {
				return nil, err
			}
			return starlark.None, d.Close()
		}), nil
	}
	attr, err := d.value.Attr(name)
	if builtin, ok := attr.(*starlark.Builtin); ok {
		return starlark.NewBuiltin(builtin.Name(), func(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			return starlark.Call(thread, builtin, args, kwargs)
		}), nil
	}
	return attr, err
}

func (d *macDisplay) Close() error {
	d.cancel()
	d.mu.Lock()
	d.value.cpu, d.value.memory, d.value.bus, d.value.closed = nil, nil, nil, true
	d.board = nil
	unregister := d.unregister
	d.unregister = nil
	d.mu.Unlock()
	if unregister != nil {
		unregister()
	}
	return nil
}

func (d *macDisplay) VMMDisplay() (vmm.DisplaySource, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(d.ctx); err != nil {
		return nil, err
	}
	if !d.started {
		d.started = true
		go d.run()
	}
	return d, nil
}

func (d *macDisplay) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return d.stop
}

func (d *macDisplay) run() {
	for d.ctx.Err() == nil {
		d.mu.Lock()
		err := d.advance(d.ctx, macDisplaySlice)
		if err != nil && d.ctx.Err() == nil {
			d.stop = err
		}
		d.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (d *macDisplay) advance(ctx context.Context, steps int) error {
	for i := 0; i < steps; i++ {
		if i&2047 == 0 {
			if err := d.ready(ctx); err != nil {
				return err
			}
		}
		effect, err := d.value.cpu.Step(d.board)
		if err != nil {
			return err
		}
		if effect == cpu.Halt {
			return fmt.Errorf("macintosh ii: processor halted at %#x", d.value.cpu.PC())
		}
	}
	return nil
}

func (d *macDisplay) Capture(ctx context.Context) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return nil, err
	}
	return d.board.Framebuffer()
}

// Portable desktop key names mapped to the Macintosh ADB keyboard matrix.
var adbDesktopKeys = map[string]byte{
	"a": 0x00, "s": 0x01, "d": 0x02, "f": 0x03, "h": 0x04, "g": 0x05,
	"z": 0x06, "x": 0x07, "c": 0x08, "v": 0x09, "b": 0x0b, "q": 0x0c,
	"w": 0x0d, "e": 0x0e, "r": 0x0f, "y": 0x10, "t": 0x11, "1": 0x12,
	"2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "equal": 0x18,
	"9": 0x19, "7": 0x1a, "minus": 0x1b, "8": 0x1c, "0": 0x1d, "bracket_right": 0x1e,
	"o": 0x1f, "u": 0x20, "bracket_left": 0x21, "i": 0x22, "p": 0x23, "ret": 0x24,
	"l": 0x25, "j": 0x26, "apostrophe": 0x27, "k": 0x28, "semicolon": 0x29,
	"backslash": 0x2a, "comma": 0x2b, "slash": 0x2c, "n": 0x2d, "m": 0x2e, "dot": 0x2f,
	"tab": 0x30, "spc": 0x31, "grave_accent": 0x32, "backspace": 0x33, "esc": 0x35,
	"meta": 0x37, "meta_r": 0x37, "super": 0x37, "super_r": 0x37,
	"shift": 0x38, "caps_lock": 0x39, "alt": 0x3a, "ctrl": 0x36,
	"shift_r": 0x3c, "alt_r": 0x3d, "ctrl_r": 0x3e,
	"left": 0x7b, "right": 0x7c, "down": 0x7d, "up": 0x7e, "delete": 0x75,
	"home": 0x73, "end": 0x77, "pgup": 0x74, "pgdn": 0x79,
	"f1": 0x7a, "f2": 0x78, "f3": 0x63, "f4": 0x76, "f5": 0x60, "f6": 0x61,
	"f7": 0x62, "f8": 0x64, "f9": 0x65, "f10": 0x6d, "f11": 0x67, "f12": 0x6f,
}

func (d *macDisplay) Input(ctx context.Context, input vmm.Input) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return err
	}
	switch input.Kind {
	case "key":
		code, ok := adbDesktopKeys[input.Key]
		if !ok {
			return fmt.Errorf("macintosh ii: unsupported keyboard key %q", input.Key)
		}
		return d.board.KeyCode(code, input.Down)
	case "keys":
		codes := make([]byte, len(input.Keys))
		for i, key := range input.Keys {
			code, ok := adbDesktopKeys[key]
			if !ok {
				return fmt.Errorf("macintosh ii: unsupported keyboard key %q", key)
			}
			codes[i] = code
		}
		for _, code := range codes {
			if err := d.sendKey(ctx, code, true); err != nil {
				return err
			}
		}
		for i := len(codes) - 1; i >= 0; i-- {
			if err := d.sendKey(ctx, codes[i], false); err != nil {
				return err
			}
		}
		return nil
	case "pointer":
		if input.Absolute || math.IsNaN(input.X) || math.IsNaN(input.Y) {
			return fmt.Errorf("macintosh ii: ADB mouse requires relative coordinates")
		}
		var buttons byte
		for _, button := range input.Buttons {
			switch button {
			case "left":
				buttons |= 1
			case "right":
				buttons |= 2
			}
		}
		x := int(max(-640, min(640, input.X)))
		y := int(max(-480, min(480, input.Y)))
		return d.board.Mouse(x, y, buttons)
	default:
		return fmt.Errorf("macintosh ii: unsupported display input %q", input.Kind)
	}
}

func (d *macDisplay) sendKey(ctx context.Context, code byte, down bool) error {
	if err := d.board.KeyCode(code, down); err != nil {
		return err
	}
	return d.advance(ctx, 130000)
}
