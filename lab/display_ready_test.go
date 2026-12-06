package lab

import (
	"context"
	"image"
	"image/color"
	"sync"
	"testing"
	"time"

	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
)

// scriptedDisplay shows one picture per capture and repeats the last.
type scriptedDisplay struct {
	mu     sync.Mutex
	frames []*image.RGBA
	shown  int
}

func (d *scriptedDisplay) Capture(context.Context) (*image.RGBA, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	frame := d.frames[min(d.shown, len(d.frames)-1)]
	d.shown++
	return frame, nil
}

func (d *scriptedDisplay) Input(context.Context, vmm.Input) error { return nil }

func (d *scriptedDisplay) captures() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shown
}

// picture is a 100×100 two-colour screen with marked pixels painted white.
func picture(width, height int, marked ...image.Point) *image.RGBA {
	frame := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			frame.SetRGBA(x, y, color.RGBA{0, uint8(128 * (y % 2)), 128, 255})
		}
	}
	for _, p := range marked {
		frame.SetRGBA(p.X, p.Y, color.RGBA{255, 255, 255, 255})
	}
	return frame
}

func TestDisplaySettlesAfterBootScreensStop(t *testing.T) {
	blank := image.NewRGBA(image.Rect(0, 0, 100, 100))
	var progress []image.Point
	frames := []*image.RGBA{blank, blank}
	for i := 0; i < 4; i++ { // a growing progress bar redraws more than the allowed share
		for x := 0; x < 100; x++ {
			progress = append(progress, image.Pt(x, i))
		}
		frames = append(frames, picture(100, 100, progress...))
	}
	// The desktop: a cursor blinks, which is within the allowed share.
	frames = append(frames, picture(100, 100), picture(100, 100, image.Pt(5, 5)), picture(100, 100))
	display := &scriptedDisplay{frames: frames}
	settle := displaySettle{Quiet: 30 * time.Millisecond}
	if !awaitDisplay(context.Background(), display, settle, 5*time.Millisecond) {
		t.Fatal("the display did not settle")
	}
	if seen := display.captures(); seen < 6+6 {
		t.Fatalf("settled after %d captures, during the boot screens", seen)
	}
}

func TestDisplayWaitsForRequiredMode(t *testing.T) {
	display := &scriptedDisplay{frames: []*image.RGBA{picture(64, 40)}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if awaitDisplay(ctx, display, displaySettle{Quiet: 10 * time.Millisecond, Width: 80}, 2*time.Millisecond) {
		t.Fatal("a text-mode picture satisfied a larger required mode")
	}
	if !awaitDisplay(context.Background(), display, displaySettle{Quiet: 10 * time.Millisecond, Width: 64, Height: 40}, 2*time.Millisecond) {
		t.Fatal("the required mode did not settle")
	}
}

func TestDisplayNeverSettlesWhileBlank(t *testing.T) {
	display := &scriptedDisplay{frames: []*image.RGBA{image.NewRGBA(image.Rect(0, 0, 32, 32))}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if awaitDisplay(ctx, display, displaySettle{Quiet: 10 * time.Millisecond}, 2*time.Millisecond) {
		t.Fatal("a blank display counted as started")
	}
}

func TestDisplayReadinessSetting(t *testing.T) {
	dict := starlark.NewDict(2)
	_ = dict.SetKey(starlark.String("quiet"), starlark.MakeInt(20))
	_ = dict.SetKey(starlark.String("width"), starlark.MakeInt(800))
	for _, c := range []struct {
		value starlark.Value
		want  displaySettle
		on    bool
	}{
		{nil, displaySettle{Quiet: defaultDisplayQuiet}, true},
		{starlark.None, displaySettle{Quiet: defaultDisplayQuiet}, true},
		{starlark.False, displaySettle{Quiet: defaultDisplayQuiet}, false},
		{starlark.Float(2.5), displaySettle{Quiet: 2500 * time.Millisecond}, true},
		{dict, displaySettle{Quiet: 20 * time.Second, Width: 800}, true},
	} {
		got, on, err := displayReadiness(c.value)
		if err != nil || got != c.want || on != c.on {
			t.Errorf("%v = %+v, %v, %v", c.value, got, on, err)
		}
	}
	bad := starlark.NewDict(1)
	_ = bad.SetKey(starlark.String("colour"), starlark.MakeInt(1))
	for _, value := range []starlark.Value{starlark.MakeInt(0), starlark.String("soon"), bad} {
		if _, _, err := displayReadiness(value); err == nil {
			t.Errorf("%v was accepted", value)
		}
	}
}
