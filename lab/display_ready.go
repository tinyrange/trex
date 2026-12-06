package lab

import (
	"bytes"
	"context"
	"errors"
	"image"
	"time"

	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
)

// displaySettle describes when a guest that reports nothing on a serial
// console counts as started: its display shows a picture, at least Width by
// Height pixels, that has stayed almost unchanged for Quiet.
type displaySettle struct {
	Quiet         time.Duration
	Width, Height int
}

const (
	defaultDisplayQuiet = 10 * time.Second
	displaySample       = time.Second
	// A blinking cursor or a ticking clock changes far fewer pixels than this
	// share of the picture; a boot screen, a progress bar or a redraw changes more.
	displayStillShare = 200 // 1/200 of the pixels
)

// displayReadiness reads a recipe's "display_ready" entry. Absent, it is the
// default quiet period; False turns the check off; a number is the quiet
// period in seconds; a dictionary may set "quiet", "width" and "height".
func displayReadiness(v starlark.Value) (displaySettle, bool, error) {
	settle := displaySettle{Quiet: defaultDisplayQuiet}
	seconds := func(v starlark.Value) (time.Duration, error) {
		f, ok := starlark.AsFloat(v)
		if !ok || f <= 0 || f > 3600 {
			return 0, errors.New("display_ready quiet period must be between 0 and 3600 seconds")
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	switch v := v.(type) {
	case nil, starlark.NoneType:
		return settle, true, nil
	case starlark.Bool:
		return settle, bool(v), nil
	case starlark.Int, starlark.Float:
		quiet, err := seconds(v)
		settle.Quiet = quiet
		return settle, true, err
	case *starlark.Dict:
		for _, item := range v.Items() {
			key, _ := starlark.AsString(item[0])
			switch key {
			case "quiet":
				quiet, err := seconds(item[1])
				if err != nil {
					return settle, false, err
				}
				settle.Quiet = quiet
			case "width", "height":
				n, err := starlark.AsInt32(item[1])
				if err != nil || n < 0 {
					return settle, false, errors.New("display_ready " + key + " must be a pixel count")
				}
				if key == "width" {
					settle.Width = n
				} else {
					settle.Height = n
				}
			default:
				return settle, false, errors.New("display_ready has no setting " + item[0].String())
			}
		}
		return settle, true, nil
	}
	return settle, false, errors.New("display_ready must be False, a number of seconds or a dictionary")
}

// awaitDisplay reports whether the display settled before ctx ended. It
// samples the picture every interval.
func awaitDisplay(ctx context.Context, display vmm.DisplaySource, settle displaySettle, interval time.Duration) bool {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var previous *image.RGBA
	var still time.Time
	for {
		select {
		case <-ctx.Done():
			return false
		case now := <-ticker.C:
			capture, cancel := context.WithTimeout(ctx, 2*time.Second)
			frame, err := display.Capture(capture)
			cancel()
			if err != nil || frame == nil || blankFrame(frame) ||
				frame.Rect.Dx() < settle.Width || frame.Rect.Dy() < settle.Height {
				previous, still = nil, time.Time{}
				continue
			}
			// The source may reuse its buffer for the next capture.
			frame = &image.RGBA{Pix: bytes.Clone(frame.Pix), Stride: frame.Stride, Rect: frame.Rect}
			if previous == nil || !stillFrame(previous, frame) {
				still = now
			} else if now.Sub(still) >= settle.Quiet {
				return true
			}
			previous = frame
		}
	}
}

// blankFrame reports whether every pixel has the same colour, as before the
// guest has drawn anything or while it switches video mode.
func blankFrame(frame *image.RGBA) bool {
	width, height := frame.Rect.Dx(), frame.Rect.Dy()
	if width == 0 || height == 0 {
		return true
	}
	first := frame.Pix[:4]
	for y := 0; y < height; y++ {
		row := frame.Pix[y*frame.Stride : y*frame.Stride+width*4]
		for x := 0; x < len(row); x += 4 {
			if !bytes.Equal(row[x:x+3], first[:3]) {
				return false
			}
		}
	}
	return true
}

// stillFrame reports whether two pictures of the same size differ in at most
// 1/displayStillShare of their pixels.
func stillFrame(a, b *image.RGBA) bool {
	if a.Rect.Size() != b.Rect.Size() {
		return false
	}
	width, height := a.Rect.Dx(), a.Rect.Dy()
	allowed := width * height / displayStillShare
	changed := 0
	for y := 0; y < height; y++ {
		rowA := a.Pix[y*a.Stride : y*a.Stride+width*4]
		rowB := b.Pix[y*b.Stride : y*b.Stride+width*4]
		if bytes.Equal(rowA, rowB) {
			continue
		}
		for x := 0; x < len(rowA); x += 4 {
			if !bytes.Equal(rowA[x:x+3], rowB[x:x+3]) {
				if changed++; changed > allowed {
					return false
				}
			}
		}
	}
	return true
}
