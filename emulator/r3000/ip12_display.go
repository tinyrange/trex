package r3000

import (
	"context"
	"errors"
	"fmt"
	"image"
	"math"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/vmm"
)

const ip12DisplaySlice = 250_000

type ip12Display struct {
	owner   *ip12Value
	ctx     context.Context
	cancel  context.CancelFunc
	stop    error
	buttons byte
}

func (v *ip12Value) VMMDisplay() (vmm.DisplaySource, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m.closed {
		return nil, fmt.Errorf("ip12: machine closed")
	}
	if err := v.ctx.Err(); err != nil {
		return nil, err
	}
	if v.display == nil {
		ctx, cancel := context.WithCancel(v.ctx)
		v.display = &ip12Display{owner: v, ctx: ctx, cancel: cancel}
		go v.display.run()
	}
	return v.display, v.display.stop
}

func (d *ip12Display) run() {
	for d.ctx.Err() == nil {
		d.owner.mu.Lock()
		err := d.advance(d.ctx)
		if err != nil {
			d.stop = err
		}
		d.owner.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (d *ip12Display) advance(ctx context.Context) error {
	stop, err := d.owner.m.Run(ctx, ip12DisplaySlice, false)
	if err != nil {
		return err
	}
	if stop.Kind != "budget" {
		return fmt.Errorf("ip12: %s at %#x while running the desktop", stop.Kind, stop.PC)
	}
	return nil
}

func (d *ip12Display) Capture(ctx context.Context) (*image.RGBA, error) {
	return d.CaptureInto(ctx, nil)
}

func (d *ip12Display) CaptureInto(ctx context.Context, frame *image.RGBA) (*image.RGBA, error) {
	d.owner.mu.Lock()
	defer d.owner.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return nil, err
	}
	return d.owner.m.graphics.screenInto(frame), nil
}

// SGI serial keyboard make codes, also documented by NetBSD's
// sys/arch/sgimips/dev/wskbdmap_sgi.c. These are distinct from PS/2 codes.
var ip12DisplayKeys = map[string]byte{
	"esc": 6, "tab": 8, "backspace": 61, "ret": 50, "spc": 82,
	"1": 7, "2": 13, "3": 14, "4": 21, "5": 22, "6": 29, "7": 30, "8": 37, "9": 38, "0": 45,
	"q": 9, "w": 15, "e": 16, "r": 23, "t": 24, "y": 31, "u": 32, "i": 39, "o": 40, "p": 47,
	"a": 10, "s": 11, "d": 17, "f": 18, "g": 25, "h": 26, "j": 33, "k": 34, "l": 41,
	"z": 19, "x": 20, "c": 27, "v": 28, "b": 35, "n": 36, "m": 43,
	"grave_accent": 54, "minus": 46, "equal": 53, "bracket_left": 48, "bracket_right": 55,
	"backslash": 56, "semicolon": 42, "apostrophe": 49, "comma": 44, "dot": 51, "slash": 52,
	"shift": 5, "shift_r": 4, "ctrl": 2, "ctrl_r": 85, "alt": 83, "alt_r": 84, "caps_lock": 3,
	"up": 80, "down": 73, "left": 72, "right": 79, "delete": 60,
	"f1": 86, "f2": 87, "f3": 88, "f4": 89, "f5": 90, "f6": 91, "f7": 92, "f8": 93,
	"f9": 94, "f10": 95, "f11": 96, "f12": 97, "print": 98, "scroll_lock": 99, "pause": 100,
	"insert": 101, "home": 102, "pgup": 103, "end": 104, "pgdn": 105, "num_lock": 106,
	"kp_0": 58, "kp_1": 57, "kp_2": 63, "kp_3": 64, "kp_4": 62, "kp_5": 68, "kp_6": 69,
	"kp_7": 66, "kp_8": 67, "kp_9": 74, "kp_decimal": 65, "kp_enter": 81,
	"kp_subtract": 75, "kp_divide": 107, "kp_multiply": 108, "kp_add": 109,
}

func (d *ip12Display) Input(ctx context.Context, input vmm.Input) error {
	d.owner.mu.Lock()
	defer d.owner.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return err
	}
	m := d.owner.m
	switch input.Kind {
	case "key":
		code := ip12DisplayKeys[input.Key]
		if code == 0 {
			return fmt.Errorf("ip12: unsupported keyboard key %q", input.Key)
		}
		return d.deliver(ctx, ip12KeyboardFrame, func() error { return m.KeyCode(code, input.Down) })
	case "keys":
		// Releasing the keys in reverse order keeps modifiers held until
		// the associated key has been released.
		strokes := make([]byte, 2*len(input.Keys))
		for i, key := range input.Keys {
			code := ip12DisplayKeys[key]
			if code == 0 {
				return fmt.Errorf("ip12: unsupported keyboard key %q", key)
			}
			strokes[i], strokes[len(strokes)-1-i] = code, code|0x80
		}
		return d.deliver(ctx, uint64(len(strokes))*ip12KeyboardFrame, func() error {
			return m.keyboard.push(strokes, m.cycles, ip12KeyboardFrame)
		})
	case "pointer":
		if input.Absolute || math.IsNaN(input.X) || math.IsNaN(input.Y) {
			return fmt.Errorf("ip12: GR1 requires relative mouse motion")
		}
		return d.pointer(ctx, input)
	default:
		return fmt.Errorf("ip12: unsupported display input %q", input.Kind)
	}
}

func (d *ip12Display) pointer(ctx context.Context, input vmm.Input) error {
	var buttons byte
	for _, button := range input.Buttons {
		switch button {
		case "left":
			buttons |= 4
		case "middle":
			buttons |= 2
		case "right":
			buttons |= 1
		}
	}
	x := int(max(-gr1Width, min(gr1Width, input.X)))
	y := int(max(-gr1Height, min(gr1Height, -input.Y)))
	for x != 0 || y != 0 || buttons != d.buttons {
		dx, dy := max(-128, min(127, x)), max(-128, min(127, y))
		err := d.deliver(ctx, ip12MouseFrame*5, func() error { return d.owner.m.Mouse(dx, dy, buttons) })
		if err != nil {
			return err
		}
		d.buttons = buttons
		x, y = x-dx, y-dy
	}
	return nil
}

func (d *ip12Display) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return d.stop
}

func (d *ip12Display) deliver(ctx context.Context, retryCycles uint64, enqueue func() error) error {
	for elapsed := uint64(0); ; elapsed += ip12DisplaySlice {
		err := enqueue()
		if !errors.Is(err, channel.ErrWouldBlock) || elapsed >= retryCycles {
			return err
		}
		if err := d.advance(ctx); err != nil {
			return err
		}
	}
}
