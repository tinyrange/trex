package power

import (
	"context"
	"fmt"
	"image"
	"math"
	"sync"
	"time"

	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
)

// imacDisplay owns a prepared Power machine once it is published to the
// lab. The run loop, framebuffer capture and input share one execution lock.
type imacDisplay struct {
	m          *Machine
	ctx        context.Context
	cancel     context.CancelFunc
	unregister func()
	mu         sync.Mutex
	track      sync.Once
	stop       error
}

func newIMacDisplay(thread *starlark.Thread, m *Machine) (*imacDisplay, error) {
	resources, err := lifecycle.ForThread(thread)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(resources.Context())
	d := &imacDisplay{m: m, ctx: ctx, cancel: cancel}
	d.unregister, err = resources.Add(d)
	if err != nil {
		cancel()
		return nil, err
	}
	m.displayOwned = true
	return d, nil
}

func (d *imacDisplay) String() string       { return "<iMac display>" }
func (d *imacDisplay) Type() string         { return "imac_display" }
func (d *imacDisplay) Freeze()              {}
func (d *imacDisplay) Truth() starlark.Bool { return starlark.True }
func (d *imacDisplay) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: iMac display")
}
func (d *imacDisplay) AttrNames() []string { return []string{"close", "status", "wait"} }
func (d *imacDisplay) Attr(name string) (starlark.Value, error) {
	switch name {
	case "status":
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.ctx.Err() != nil || d.stop != nil {
			return starlark.String("stopped"), nil
		}
		return starlark.String("running"), nil
	case "wait":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(name, args, kwargs); err != nil {
				return nil, err
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.stop == nil {
				return star.NewRecord(starlark.StringDict{"clean": starlark.True}), nil
			}
			return star.NewRecord(starlark.StringDict{
				"clean": starlark.False, "reason": starlark.String("iMac execution stopped"), "detail": starlark.String(d.stop.Error()),
			}), nil
		}), nil
	case "close":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(name, args, kwargs); err != nil {
				return nil, err
			}
			return starlark.None, d.Close()
		}), nil
	}
	return nil, nil
}

func (d *imacDisplay) Close() error {
	d.cancel()
	d.mu.Lock()
	d.m = nil
	unregister := d.unregister
	d.unregister = nil
	d.mu.Unlock()
	if unregister != nil {
		unregister()
	}
	return nil
}

func (d *imacDisplay) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return d.stop
}

func (d *imacDisplay) VMMDisplay() (vmm.DisplaySource, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(d.ctx); err != nil {
		return nil, err
	}
	d.track.Do(func() { go d.run() })
	return d, nil
}

func (d *imacDisplay) run() {
	for d.ctx.Err() == nil {
		d.mu.Lock()
		if d.ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		reason, err := d.m.Run(500000)
		if err == nil && reason.Kind != "budget" && reason.Kind != "idle-skip" && reason.Kind != "idle" {
			err = fmt.Errorf("%s: %s", reason.Kind, reason.Detail)
		}
		d.stop = err
		d.mu.Unlock()
		if err != nil {
			return
		}
		if reason.Kind == "idle" {
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
	}
}

func (d *imacDisplay) Capture(ctx context.Context) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return nil, err
	}
	frame, err := d.m.grackle.video.screen()
	if err != nil {
		return nil, fmt.Errorf("iMac display after %d instructions at %#x: %w", d.m.Instructions(), d.m.CPUs[0].PC, err)
	}
	return frame, nil
}

func (d *imacDisplay) Input(ctx context.Context, input vmm.Input) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(ctx); err != nil {
		return err
	}
	usb := d.m.grackle.usb.host
	switch input.Kind {
	case "key":
		return usb.Key(input.Key, input.Down)
	case "keys":
		for _, key := range input.Keys {
			if err := usb.Key(key, true); err != nil {
				return err
			}
		}
		for i := len(input.Keys) - 1; i >= 0; i-- {
			if err := usb.Key(input.Keys[i], false); err != nil {
				return err
			}
		}
		return nil
	case "pointer":
		if input.Absolute || math.IsNaN(input.X) || math.IsNaN(input.Y) {
			return fmt.Errorf("iMac USB mouse requires relative coordinates")
		}
		var buttons byte
		for _, button := range input.Buttons {
			switch button {
			case "left":
				buttons |= 1
			case "right":
				buttons |= 2
			case "middle":
				buttons |= 4
			}
		}
		x, y := int(max(-127, min(127, input.X))), int(max(-127, min(127, input.Y)))
		return usb.Mouse(x, y, buttons)
	}
	return fmt.Errorf("unsupported iMac display input %q", input.Kind)
}
