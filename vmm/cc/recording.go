package cc

import (
	"context"
	"fmt"
	"image"
	"io"
	"sync"
	"time"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ramfb"
	"github.com/tinyrange/trex/vmm/rawvideo"
)

// RecordFrames takes ownership of a pipe, emitting fixed-size RGB24 images.
// Its reader chooses the codec and owns the resulting movie.
func (d *driver) RecordFrames(ctx context.Context, o vmm.RecordingOptions, output io.WriteCloser) (vmm.Recording, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	d.recordMu.Lock()
	defer d.recordMu.Unlock()
	if d.recording != nil && !d.recording.Stats().Done {
		return nil, fmt.Errorf("a recording is already active")
	}
	life, cancel := context.WithCancel(d.ctx)
	r := &ccRecording{start: time.Now(), stop: cancel, done: make(chan struct{})}
	first := make(chan struct{})
	go func() {
		defer close(r.done)
		defer cancel()
		var screen *image.RGBA
		var snapshot []byte
		sampling, stop := context.WithTimeout(life, o.Duration)
		defer stop()
		// Closing a blocked pipe must also unblock a writer on VM teardown.
		closePipe := sync.OnceFunc(func() { _ = output.Close() })
		finished := make(chan struct{})
		defer close(finished)
		interrupt := context.AfterFunc(sampling, func() {
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			select {
			case <-finished:
			case <-timer.C:
				closePipe()
			}
		})
		defer interrupt()
		defer closePipe()
		err := rawvideo.Stream(sampling, life, output, o, r.start, func(ctx context.Context) (image.Image, error) {
			var changed bool
			err := d.readDisplay(ctx, func() error {
				var err error
				if d.pc.virtioGPU == nil {
					snapshot, changed, err = ramfb.Snapshot(d.pc.displayMemory(), snapshot)
					if err != nil || snapshot != nil {
						return err
					}
				}
				screen, err = d.pc.captureInto(screen)
				return err
			})
			if err != nil {
				return nil, err
			}
			if snapshot != nil {
				if !changed {
					return nil, nil
				}
				// Convert the owned snapshot after the guest resumes.
				screen, err = ramfb.CaptureInto(snapshot, screen)
			}
			return screen, err
		}, func(count int64, held bool) {
			r.mu.Lock()
			r.stats.Frames = count
			if held {
				r.stats.Duplicated++
			}
			r.mu.Unlock()
			if count == 1 {
				close(first)
			}
		})
		r.mu.Lock()
		defer r.mu.Unlock()
		r.err = err
		r.stats.Elapsed = time.Since(r.start)
		r.stats.Done = true
	}()
	select {
	case <-first:
	case <-r.done:
		if r.err != nil {
			return nil, r.err
		}
		return nil, fmt.Errorf("raw recording ended before first frame")
	case <-ctx.Done():
		_ = r.Close()
		return nil, ctx.Err()
	}
	d.recording = r
	return r, nil
}

type ccRecording struct {
	start time.Time
	stop  context.CancelFunc
	done  chan struct{}
	mu    sync.Mutex
	stats vmm.RecordingStats
	err   error
}

func (r *ccRecording) Stats() vmm.RecordingStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	if !s.Done {
		s.Elapsed = time.Since(r.start)
	}
	return s
}
func (r *ccRecording) Stop(ctx context.Context) (storage.File, error) {
	r.stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.done:
		return nil, r.err
	}
}
func (r *ccRecording) Close() error {
	r.stop()
	<-r.done
	return r.err
}
