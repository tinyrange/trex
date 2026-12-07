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

func TestStrictDisplayWaitsOutSpinner(t *testing.T) {
	// A busy spinner turns a few pixels each sample, within the default
	// share, on a "preparing" screen that is not yet the desktop.
	var spinner []*image.RGBA
	for i := 0; i < 40; i++ {
		spinner = append(spinner, picture(100, 100, image.Pt(50+i%4, 50)))
	}
	settle := displaySettle{Quiet: 20 * time.Millisecond}
	if !awaitDisplay(context.Background(), &scriptedDisplay{frames: spinner}, settle, 2*time.Millisecond) {
		t.Fatal("the default check did not accept the spinner as still")
	}
	settle.Strict = true
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	cycling := &scriptedDisplay{frames: append(append([]*image.RGBA{}, spinner...), spinner...)}
	if awaitDisplay(ctx, cycling, settle, 2*time.Millisecond) {
		t.Fatal("a strict check accepted a spinning picture")
	}
	desktop := &scriptedDisplay{frames: append(spinner[:4:4], picture(100, 100))}
	if !awaitDisplay(context.Background(), desktop, settle, 2*time.Millisecond) {
		t.Fatal("a strict check did not settle on an unchanging picture")
	}
	if seen := desktop.captures(); seen < 5 {
		t.Fatalf("settled after %d captures, during the spinner", seen)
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

// shaded is a width×height screen of colour c with a rectangle of colour r.
func shaded(width, height int, c color.RGBA, rect image.Rectangle, r color.RGBA) *image.RGBA {
	frame := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			if (image.Point{x, y}).In(rect) {
				frame.SetRGBA(x, y, r)
			} else {
				frame.SetRGBA(x, y, c)
			}
		}
	}
	return frame
}

func TestDisplayDetailWaitsOutDarkLogonScreen(t *testing.T) {
	// Windows 11's first logon holds a near-black screen with one console
	// window for minutes: two dark shades and a light title bar (5% of the
	// screen). The desktop that follows has a wallpaper.
	logon := shaded(200, 100, color.RGBA{20, 20, 20, 255}, image.Rect(20, 10, 180, 90), color.RGBA{12, 12, 12, 255})
	for y := 10; y < 15; y++ {
		for x := 20; x < 180; x++ {
			logon.SetRGBA(x, y, color.RGBA{240, 240, 240, 255})
		}
	}
	wallpaper := picture(200, 100)
	for y := 0; y < 50; y++ {
		for x := 0; x < 200; x++ {
			wallpaper.SetRGBA(x, y, color.RGBA{30, 80, 200, 255})
		}
	}
	if share := detailShare(logon); share < 0.03 || share > 0.06 {
		t.Fatalf("logon screen detail %.3f", share)
	}
	settle := displaySettle{Quiet: 10 * time.Millisecond, Strict: true}
	if !awaitDisplay(context.Background(), &scriptedDisplay{frames: []*image.RGBA{logon}}, settle, 2*time.Millisecond) {
		t.Fatal("without detail the still logon screen did not count")
	}
	settle.Detail = 0.25
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if awaitDisplay(ctx, &scriptedDisplay{frames: []*image.RGBA{logon}}, settle, 2*time.Millisecond) {
		t.Fatal("the dark logon screen counted as the desktop")
	}
	frames := []*image.RGBA{}
	for i := 0; i < 20; i++ {
		frames = append(frames, logon)
	}
	desktop := &scriptedDisplay{frames: append(frames, wallpaper)}
	if !awaitDisplay(context.Background(), desktop, settle, 2*time.Millisecond) {
		t.Fatal("the wallpapered desktop did not settle")
	}
	if seen := desktop.captures(); seen < 21 {
		t.Fatalf("settled after %d captures, on the logon screen", seen)
	}
}

func TestDisplayDefaultAcceptsBlackDesktop(t *testing.T) {
	// Windows 7's classic desktop is black but for a taskbar and an icon;
	// DOS and Validation OS show a few lines of text on black. Without a
	// detail setting only a perfectly uniform picture is rejected.
	taskbar := shaded(200, 100, color.RGBA{0, 0, 0, 255}, image.Rect(0, 94, 200, 100), color.RGBA{240, 240, 240, 255})
	prompt := shaded(200, 100, color.RGBA{0, 0, 0, 255}, image.Rect(0, 0, 4, 2), color.RGBA{170, 170, 170, 255})
	for _, frame := range []*image.RGBA{taskbar, prompt} {
		if !awaitDisplay(context.Background(), &scriptedDisplay{frames: []*image.RGBA{frame}}, displaySettle{Quiet: 10 * time.Millisecond, Strict: true}, 2*time.Millisecond) {
			t.Fatal("a still picture on black did not settle")
		}
	}
}

func TestDisplayReadinessSetting(t *testing.T) {
	dict := starlark.NewDict(2)
	_ = dict.SetKey(starlark.String("quiet"), starlark.MakeInt(20))
	_ = dict.SetKey(starlark.String("width"), starlark.MakeInt(800))
	strict := starlark.NewDict(1)
	_ = strict.SetKey(starlark.String("strict"), starlark.True)
	detail := starlark.NewDict(1)
	_ = detail.SetKey(starlark.String("detail"), starlark.Float(0.25))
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
		{strict, displaySettle{Quiet: defaultDisplayQuiet, Strict: true}, true},
		{detail, displaySettle{Quiet: defaultDisplayQuiet, Detail: 0.25}, true},
	} {
		got, on, err := displayReadiness(c.value)
		if err != nil || got != c.want || on != c.on {
			t.Errorf("%v = %+v, %v, %v", c.value, got, on, err)
		}
	}
	bad := starlark.NewDict(1)
	_ = bad.SetKey(starlark.String("colour"), starlark.MakeInt(1))
	badStrict := starlark.NewDict(1)
	_ = badStrict.SetKey(starlark.String("strict"), starlark.MakeInt(1))
	badDetail := starlark.NewDict(1)
	_ = badDetail.SetKey(starlark.String("detail"), starlark.MakeInt(1))
	for _, value := range []starlark.Value{starlark.MakeInt(0), starlark.String("soon"), bad, badStrict, badDetail} {
		if _, _, err := displayReadiness(value); err == nil {
			t.Errorf("%v was accepted", value)
		}
	}
}
