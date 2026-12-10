package cc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"sync"
	"time"

	"github.com/tinyrange/trex/emulator/uefi"
	starfile "github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ramfb"
	"j5.nz/cc/hypervisor"
)

type request struct {
	ctx   context.Context
	run   func() error
	reply chan error
}

func (r request) execute() {
	if err := r.ctx.Err(); err != nil {
		r.reply <- err
		return
	}
	r.reply <- r.run()
}

type driver struct {
	recordMu       sync.Mutex
	recording      *ccRecording
	backend        *Backend
	runSlots       chan struct{}
	entered        bool
	runMu          sync.Mutex
	runCancel      context.CancelFunc
	pc             *pc
	cpuMu          sync.Mutex // protects cancellation targets across reconstruction
	rebuild        func() (*pc, error)
	resetRequested bool
	resetSource    string
	resetCPU       hypervisor.X86
	platformClosed bool
	ctx            context.Context
	cancel         context.CancelFunc
	requests       chan request
	events         chan vmm.Event
	ready          chan struct{}
	done, finished chan struct{}
	mu             sync.Mutex
	state          vmm.State
	result         *vmm.Result
	closeErr       error
	breakpointSkip int
	breakpointHit  bool // owned by the native CPU loop
}

func newDriver(ctx context.Context, p *pc, paused bool) *driver {
	return newRestartableDriver(ctx, p, paused, nil)
}
func newDriverFor(ctx context.Context, p *pc, paused bool, backend *Backend) *driver {
	return newRestartableDriverFor(ctx, p, paused, nil, backend)
}
func newRestartableDriver(ctx context.Context, p *pc, paused bool, rebuild func() (*pc, error)) *driver {
	return newRestartableDriverFor(ctx, p, paused, rebuild, &Backend{})
}
func newRestartableDriverFor(ctx context.Context, p *pc, paused bool, rebuild func() (*pc, error), backend *Backend) *driver {
	ctx, cancel := context.WithCancel(ctx)
	d := &driver{backend: backend, pc: p, ctx: ctx, cancel: cancel, rebuild: rebuild, runSlots: p.runSlots,
		requests: make(chan request, 16),
		events:   make(chan vmm.Event, 32),
		ready:    make(chan struct{}, 1),
		done:     make(chan struct{}),
		finished: make(chan struct{}),
		state:    vmm.State{Name: "running", Running: !paused},
	}
	if paused {
		d.state.Name = "paused"
	}
	p.asyncDMAReads = true
	go d.loop()
	return d
}
func (d *driver) BackendID() string           { return d.backend.ID() }
func (d *driver) Capabilities() []string      { return d.backend.Capabilities() }
func (d *driver) DebugReady() <-chan struct{} { return d.ready }
func (d *driver) Status(context.Context) (vmm.State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state, nil
}
func (d *driver) emit(kind string, payload any) {
	select {
	case d.events <- vmm.Event{Kind: kind, Timestamp: d.pc.now(), Backend: d.BackendID(), Payload: payload}:
		select {
		case d.ready <- struct{}{}:
		default:
		}
	default:
	}
}
func (d *driver) finish(reason, detail string, clean bool) {
	d.mu.Lock()
	if d.result != nil {
		d.mu.Unlock()
		return
	}
	r := vmm.Result{Reason: reason, Detail: detail, Clean: clean, Backend: d.BackendID(), Finished: d.pc.now()}
	d.result = &r
	d.state = vmm.State{Name: "stopped"}
	d.mu.Unlock()
	d.emit("exit", r)
	close(d.finished)
}
func (d *driver) closePlatform() error {
	if d.platformClosed {
		return nil
	}
	d.platformClosed = true
	err := d.pc.completeIDEDMARead(true)
	if d.pc.nvme != nil {
		d.pc.nvme.controller.CloseIO()
	}
	if d.pc.pciNIC != nil {
		err = errors.Join(err, d.pc.pciNIC.port.Close())
	}
	if d.pc.nic != nil {
		err = errors.Join(err, d.pc.nic.port.Close())
	}
	if d.pc.virtioGPU != nil {
		err = errors.Join(err, d.pc.virtioGPU.Close())
	}
	return errors.Join(err, d.pc.devices.Close(), d.pc.cpu.Close())
}

func (d *driver) loop() {
	defer close(d.done)
	defer close(d.events)
	defer func() {
		d.cpuMu.Lock()
		err := d.closePlatform()
		d.cpuMu.Unlock()
		d.mu.Lock()
		d.closeErr = err
		d.mu.Unlock()
	}()
	d.emit("started", nil)
	for {
		// USB frame/interrupt service must not wait for the sole vCPU to
		// exit native execution. Reuse the device-owner coordinator without
		// shortening native slices (which can starve host split-lock handling).
		if len(d.pc.cpus) > 1 || len(d.pc.cpus) == 1 && d.pc.uhci != nil {
			d.loopSMP()
		} else {
			d.loopSingle()
		}
		if d.ctx.Err() != nil {
			d.finish("closed", "", true)
			return
		}
		if !d.resetRequested {
			return
		}
		reset := d.resetDetails()
		d.resetCPU = nil
		d.resetSource = ""
		// Both execution loops have joined all vCPUs before returning here.
		// Free the old RAM before allocating the replacement machine.
		var variables []uefi.Variable
		if d.pc.efi != nil {
			variables = d.pc.efi.NonvolatileVariables()
		}
		d.cpuMu.Lock()
		err := d.closePlatform()
		if err == nil {
			var next *pc
			next, err = d.rebuild()
			if err == nil {
				d.pc = next
				d.platformClosed = false
				d.pc.asyncDMAReads = true
				if d.pc.efi != nil {
					err = d.pc.efi.RestoreNonvolatileVariables(variables)
				}
			}
		}
		d.cpuMu.Unlock()
		d.resetRequested = false
		if err != nil {
			d.finish("guest_failure", "reset: "+err.Error(), false)
			return
		}
		d.breakpointHit = false
		d.entered = false
		d.emit("reset", reset)
	}
}

func (d *driver) firmwareTransition(err error) error {
	var reset *uefi.ResetRequest
	if !errors.As(err, &reset) && !errors.Is(err, errACPIReset) {
		return err
	}
	if reset != nil && reset.Type == 2 {
		if d.pc.acpi == nil {
			return fmt.Errorf("cc: firmware shutdown requires ACPI")
		}
		d.pc.acpi.poweroff = true
		return nil
	}
	if d.rebuild == nil {
		return fmt.Errorf("cc: machine cannot be reconstructed for reset")
	}
	if !d.resetRequested {
		d.resetSource = "acpi"
		if reset != nil {
			d.resetSource = "uefi"
		}
		d.resetCPU = d.pc.cpu
	}
	d.resetRequested = true
	return nil
}

func (d *driver) loopSingle() {
	for {
		if d.resetRequested {
			return
		}
		state, _ := d.Status(d.ctx)
		if !state.Running {
			select {
			case <-d.ctx.Done():
				d.finish("closed", "", true)
				return
			case r := <-d.requests:
				r.execute()
			}
			continue
		}
		select {
		case <-d.ctx.Done():
			d.finish("closed", "", true)
			return
		case r := <-d.requests:
			r.execute()
			continue
		default:
		}
		d.entered = true
		ex, err := d.runSingleSlice()
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			continue
		}
		if err == nil {
			switch ex.Reason {
			case hypervisor.X86ExitDebug:
				err = d.handleDebugExit()
			case 0:
				continue
			case hypervisor.X86ExitIO:
				err = d.pc.handleIO(ex)
			case hypervisor.X86ExitMMIO:
				err = d.pc.handleMMIO(ex)
			case hypervisor.X86ExitShutdown:
				d.finish("guest_failure", d.pc.tripleFaultDetail(d.pc.cpu), false)
				continue
			default:
				err = fmt.Errorf("unhandled x86 exit %d", ex.Reason)
			}
		}
		err = d.firmwareTransition(err)
		if d.resetRequested {
			return
		}
		if err != nil {
			d.finish("guest_failure", err.Error(), false)
		}
		if d.pc.acpi != nil && d.pc.acpi.poweroff {
			d.finish("shutdown", "ACPI S5", true)
		}
	}
}
func (d *driver) runSingleSlice() (hypervisor.X86Exit, error) {
	if d.runSlots == nil {
		ctx, cancel := context.WithTimeout(d.ctx, 50*time.Millisecond)
		defer cancel()
		return d.pc.runDevices(ctx)
	}

	// Publish the cancellation before entry. A request enqueued after the
	// length check will cancel this context, even if KVM has not entered yet.
	ctx, cancel := context.WithCancel(d.ctx)
	d.runMu.Lock()
	if len(d.requests) != 0 {
		d.runMu.Unlock()
		cancel()
		return hypervisor.X86Exit{}, context.Canceled
	}
	d.runCancel = cancel
	d.runMu.Unlock()
	defer func() {
		d.runMu.Lock()
		d.runCancel = nil
		d.runMu.Unlock()
		cancel()
	}()
	// Keep the remaining vCPUs parked in Go while at most one execution
	// slot per available logical CPU enters the kernel. Only active holders
	// arm a timer. A host command can interrupt either wait or execution.
	select {
	case d.runSlots <- struct{}{}:
	case <-ctx.Done():
		return hypervisor.X86Exit{}, ctx.Err()
	}
	defer func() { <-d.runSlots }()
	slice, stop := context.WithTimeout(ctx, max(50*time.Millisecond, d.pc.runSlice))
	defer stop()
	return d.pc.runDevices(slice)
}

func (d *driver) submit(ctx context.Context, fn func() error) (<-chan error, error) {
	r := request{ctx: ctx, run: fn, reply: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.done:
		return nil, &vmm.Error{Code: vmm.ErrorState, Message: "cc VM is closed"}
	case d.requests <- r:
	}
	if d.runSlots != nil {
		d.runMu.Lock()
		if d.runCancel != nil {
			d.runCancel()
		}
		d.runMu.Unlock()
	} else {
		d.cancelCPUs()
	}
	return r.reply, nil
}

func (d *driver) call(ctx context.Context, fn func() error) error {
	reply, err := d.submit(ctx, fn)
	if err != nil {
		return err
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-d.done:
		return &vmm.Error{Code: vmm.ErrorState, Message: "cc VM is closed"}
	}
}
func (d *driver) Pause(ctx context.Context) error {
	return d.call(ctx, func() error {
		if err := d.pc.completeIDEDMARead(true); err != nil {
			return err
		}
		if d.pc.nvme != nil {
			if err := d.pc.nvme.controller.PollIO(true); err != nil {
				return err
			}
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.result != nil {
			return &vmm.Error{Code: vmm.ErrorState, Message: "VM has stopped"}
		}
		d.state = vmm.State{Name: "paused"}
		d.emit("paused", nil)
		return nil
	})
}
func (d *driver) handleDebugExit() error {
	if len(d.pc.cpus) > 1 {
		return fmt.Errorf("execution breakpoints require one vCPU")
	}
	d.breakpointHit = true
	if d.breakpointSkip > 0 {
		d.breakpointSkip--
		return d.skipBreakpoint()
	}
	d.mu.Lock()
	d.state = vmm.State{Name: "paused"}
	d.mu.Unlock()
	d.emit("paused", "breakpoint")
	return nil
}

func (d *driver) skipBreakpoint() error {
	if d.breakpointHit {
		r, err := d.pc.cpu.Registers()
		if err != nil {
			return err
		}
		r.Rflags |= 1 << 16 // RF suppresses the current execution breakpoint once
		if err := d.pc.cpu.SetRegisters(r); err != nil {
			return err
		}
		d.breakpointHit = false
	}
	return nil
}
func (d *driver) Resume(ctx context.Context) error {
	return d.call(ctx, func() error {
		if err := d.skipBreakpoint(); err != nil {
			return err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.result != nil {
			return &vmm.Error{Code: vmm.ErrorState, Message: "VM has stopped"}
		}
		d.state = vmm.State{Name: "running", Running: true}
		d.emit("resumed", nil)
		return nil
	})
}
func (d *driver) Stop(ctx context.Context) error {
	return d.call(ctx, func() error {
		if err := d.pc.completeIDEDMARead(true); err != nil {
			return err
		}
		if d.pc.nvme != nil {
			if err := d.pc.nvme.controller.PollIO(true); err != nil {
				return err
			}
		}
		d.finish("stopped", "", true)
		return nil
	})
}
func (d *driver) Reset(context.Context) error {
	return &vmm.Error{Code: vmm.ErrorUnsupported, Message: "cc reset is not implemented"}
}
func (d *driver) Powerdown(ctx context.Context) error {
	return d.call(ctx, func() error {
		d.pc.invalidateRewind()
		if d.pc.acpi == nil {
			return &vmm.Error{Code: vmm.ErrorUnsupported, Message: "the legacy PC has no ACPI power button"}
		}
		d.pc.acpi.status |= 1 << 8
		return d.pc.acpi.updateIRQ()
	})
}
func (d *driver) Close(ctx context.Context) error {
	d.cancel()
	d.cancelCPUs()
	d.recordMu.Lock()
	if d.recording != nil {
		_ = d.recording.Close()
	}
	d.recordMu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-d.done:
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.closeErr
	}
}
func (d *driver) Wait(ctx context.Context) (vmm.Result, error) {
	select {
	case <-ctx.Done():
		return vmm.Result{}, ctx.Err()
	case <-d.finished:
		d.mu.Lock()
		defer d.mu.Unlock()
		return *d.result, nil
	}
}
func (d *driver) NextEvent(ctx context.Context) (vmm.Event, error) {
	consume := func(e vmm.Event) vmm.Event {
		select {
		case <-d.ready:
		default:
		}
		if len(d.events) != 0 {
			select {
			case d.ready <- struct{}{}:
			default:
			}
		}
		return e
	}
	select {
	case e, ok := <-d.events:
		if !ok {
			return vmm.Event{}, &vmm.Error{Code: vmm.ErrorState, Message: "VM closed"}
		}
		return consume(e), nil
	default:
	}
	select {
	case <-ctx.Done():
		return vmm.Event{}, ctx.Err()
	case e, ok := <-d.events:
		if !ok {
			return vmm.Event{}, &vmm.Error{Code: vmm.ErrorState, Message: "VM closed"}
		}
		return consume(e), nil
	}
}
func (d *driver) Capture(ctx context.Context) (*image.RGBA, error) {
	var frame *image.RGBA
	err := d.call(ctx, func() error {
		var err error
		frame, err = d.pc.capture()
		return err
	})
	if err != nil {
		return nil, err
	}
	return frame, nil
}

func (d *driver) CaptureInto(ctx context.Context, dst *image.RGBA) (*image.RGBA, error) {
	var frame *image.RGBA
	err := d.readDisplay(ctx, func() error {
		var err error
		frame, err = d.pc.captureInto(dst)
		return err
	})
	return frame, err
}

func (d *driver) readDisplay(ctx context.Context, fn func() error) error {
	reply, err := d.submit(ctx, fn)
	if err != nil {
		return err
	}
	// Wait for the CPU loop to release caller-owned buffers even on cancellation.
	select {
	case err := <-reply:
		return err
	case <-d.done:
		return &vmm.Error{Code: vmm.ErrorState, Message: "cc VM is closed"}
	}
}

func (d *driver) Screenshot(ctx context.Context, format string) (starfile.File, error) {
	if format != "png" {
		return nil, &vmm.Error{Code: vmm.ErrorUnsupported, Message: "cc screenshots require PNG"}
	}
	// Capture owns its pixels. Only copying guest memory requires stopping
	// the CPU; PNG compression can run after the serialized request returns.
	img, err := d.Capture(ctx)
	if err != nil {
		return nil, err
	}
	return encodeScreenshot(img, "cc-vga.png")
}

func encodeScreenshot(img *image.RGBA, name string) (starfile.File, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return &starfile.Bytes{Name: name, Data: buf.Bytes()}, nil
}

func (p *pc) capture() (*image.RGBA, error) {
	return p.captureInto(nil)
}

func (p *pc) captureInto(dst *image.RGBA) (*image.RGBA, error) {
	if p.svga != nil && p.svga.enabled {
		return p.svga.capture(dst), nil
	}
	if p.virtioGPU != nil {
		if frame := p.virtioGPU.Capture(); frame != nil {
			return frame, nil
		}
	}
	frame, err := ramfb.CaptureInto(p.displayMemory(), dst)
	if frame != nil || err != nil {
		return frame, err
	}
	return p.vga.screenshot()
}
