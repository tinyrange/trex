package lab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/tinyrange/trex/network/tn5250/web5250"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/emulator/s390"
	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	starfile "github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ethernet"
	vmmstar "github.com/tinyrange/trex/vmm/star"
	"go.starlark.net/starlark"
)

// MediaSource hands the caller an owned read-only original-media file.
type MediaSource func(ref string) (starfile.File, func() error, error)

type StarFactory struct {
	Context      context.Context
	Recipes      fs.FS
	Media        MediaSource
	QEMUEthernet func(context.Context, *ethernet.Switch) (string, func() error, error)
	Alpine       *AlpineRepository
	Templates    *MediaTemplates
}

type labCommand struct {
	seq, op  int
	name     string
	password string
	result   chan error
}

type machineTrust struct {
	computer, password, address string
	sid, guid                   starlark.Value
	provisioned                 bool
	sequence                    int
}

type starGuest struct {
	cancel    context.CancelFunc
	done      chan struct{}
	surfaces  []Surface
	message   string
	address   string
	commands  chan labCommand
	sid, guid starlark.Value
	// Only the lab's serialized apply operation allocates through a guest.
	accounts map[string]*machineTrust
	sequence int
	err      error // Read only after done closes.
	// booting is set while a guest with readiness text has not shown it yet.
	booting atomic.Bool
}

func (g *starGuest) Booting() bool { return g.booting.Load() }

func (g *starGuest) Surfaces() []Surface   { return g.surfaces }
func (g *starGuest) Message() string       { return g.message }
func (g *starGuest) Address() string       { return g.address }
func (g *starGuest) Done() <-chan struct{} { return g.done }
func (g *starGuest) Err() error            { return displayError(g.err) }

func (g *starGuest) Close() error {
	g.cancel()
	<-g.done
	if errors.Is(g.err, context.Canceled) {
		return nil
	}
	return g.err
}

func computerID(request StartRequest) string {
	if name := request.Node.String(request.Recipe, "computerName"); name != "" {
		return strings.ToUpper(name)
	}
	sum := sha256.Sum256([]byte(request.Node.ID))
	return "LAB" + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

func (g *starGuest) trustFor(id, computer string) (*machineTrust, error) {
	if current := g.accounts[id]; current != nil && (current.computer == computer || g.guid != nil) {
		return current, nil
	}
	t := &machineTrust{computer: computer, password: strings.ToLower(computer), sid: g.sid, guid: g.guid}
	for other, account := range g.accounts {
		if other != id && account.computer == computer {
			return nil, fmt.Errorf("computer name %s already belongs to another lab node", computer)
		}
	}
	if g.guid != nil {
		if len(g.accounts) >= 32 {
			return nil, errors.New("this controller’s preprovisioned workstation pool is full")
		}
		t.computer = fmt.Sprintf("CLIENT%d", 2000+len(g.accounts))
		t.address = fmt.Sprintf("10.20.0.%d", len(g.accounts)+2)
		t.provisioned = true
	}
	g.accounts[id] = t
	return t, nil
}

func (g *starGuest) command(ctx context.Context, trust *machineTrust, op int) error {
	if trust.sequence == 0 {
		g.sequence++
		trust.sequence = g.sequence
	}
	command := labCommand{trust.sequence, op, trust.computer, trust.password, make(chan error, 1)}
	select {
	case g.commands <- command:
	case <-g.done:
		return errors.New("the domain controller stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-command.result:
		return err
	case <-g.done:
		return errors.New("the domain controller stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *starGuest) reserve(ctx context.Context, trust *machineTrust) error {
	if trust.provisioned {
		return nil
	}
	if err := g.command(ctx, trust, 1); err != nil {
		return err
	}
	trust.provisioned = true
	return nil
}

// alpine is the lab's repository, or the process's for a factory that was
// given none.
func (f StarFactory) alpine() (*AlpineRepository, error) {
	if f.Alpine != nil {
		return f.Alpine, nil
	}
	return NewAlpineRepository()
}

func (f StarFactory) Start(ctx context.Context, request StartRequest) (Guest, error) {
	return f.start(ctx, request, false)
}

func (f StarFactory) start(ctx context.Context, request StartRequest, preparing bool) (Guest, error) {
	if request.service == "web_server" {
		return f.startWebServer(ctx, request)
	}
	life, cancel := context.WithCancel(f.Context)
	g := &starGuest{cancel: cancel, done: make(chan struct{}), commands: make(chan labCommand), accounts: make(map[string]*machineTrust)}
	ready := make(chan struct{})
	go func() {
		defer close(g.done)
		g.err = f.run(life, ctx, request, g, ready, preparing)
	}()
	select {
	case <-ready:
		if ctx.Err() == nil {
			return g, nil
		}
	case <-g.done:
		err := displayError(g.err)
		if err == nil {
			err = errors.New("recipe exited before the machine was available")
		}
		cancel()
		return nil, err
	case <-ctx.Done():
	}
	cancel()
	<-g.done
	return nil, ctx.Err()
}

func displayError(err error) error {
	var eval *starlark.EvalError
	if errors.As(err, &eval) {
		return errors.New(strings.TrimPrefix(eval.Msg, "fail: "))
	}
	return err
}

func configValue(v any) starlark.Value {
	switch v := v.(type) {
	case string:
		return starlark.String(v)
	case bool:
		return starlark.Bool(v)
	case int:
		return starlark.MakeInt(v)
	case float64:
		return starlark.MakeInt(int(v))
	case []string:
		values := make(starlark.Tuple, len(v))
		for i, id := range v {
			values[i] = starlark.String(id)
		}
		return values
	}
	return starlark.None
}

func dictionary(fields map[string]starlark.Value) *starlark.Dict {
	d := starlark.NewDict(len(fields))
	for k, v := range fields {
		if v != nil {
			_ = d.SetKey(starlark.String(k), v)
		}
	}
	return d
}

func value(d *starlark.Dict, key string) starlark.Value {
	out, ok, _ := d.Get(starlark.String(key))
	if !ok || out == starlark.None {
		return nil
	}
	return out
}

func (f StarFactory) run(life, apply context.Context, req StartRequest, guest *starGuest, ready chan struct{}, preparing bool) error {
	cfg := make(map[string]starlark.Value)
	for _, field := range req.Recipe.Fields {
		if field.Kind == "password" {
			credential, err := hex.DecodeString(req.Node.String(req.Recipe, field.Key))
			if err != nil {
				return fmt.Errorf("invalid stored credential for %s", field.Label)
			}
			cfg[field.Key] = starlark.Bytes(credential)
			continue
		}
		cfg[field.Key] = configValue(req.Node.Value(req.Recipe, field.Key))
	}
	for name, data := range req.Recipe.BuildData {
		cfg[name] = starlark.Bytes(data)
	}
	if req.Recipe.ImageInputs != nil {
		inputs, err := req.Recipe.ImageInputs(life)
		if err != nil {
			return fmt.Errorf("%s image inputs: %w", req.Recipe.Title, err)
		}
		for name, data := range inputs {
			cfg[name] = starlark.Bytes(data)
		}
	}
	if req.Recipe.ClusterMember {
		if req.Switch != nil {
			cfg["clusterCredential"] = starlark.Bytes(string(req.clusterCredential[:]))
		}
		cfg["expectedVotes"] = starlark.MakeInt(req.Node.expectedVotes)
	}
	computer := computerID(req)
	var domain *starGuest
	var trust *machineTrust
	if req.Domain != nil {
		var ok bool
		domain, ok = req.Domain.(*starGuest)
		if !ok || domain.sid == nil {
			return errors.New("the selected domain controller is unavailable")
		}
		var err error
		trust, err = domain.trustFor(req.Node.ID, computer)
		if err != nil {
			return err
		}
		computer = trust.computer
	}
	cfg["machineName"] = starlark.String(computer)
	cfg["programGroup"] = starlark.NewBuiltin("program_group", programGroupBuiltin)
	hash := sha256.Sum256([]byte(req.Node.ID))
	hardware := hardwareAddress(req.Node.ID)
	mac := net.HardwareAddr(hardware[:]).String()
	address := fmt.Sprintf("10.20.0.%d", 64+int(hash[4])%160)
	cfg["netAddress"] = starlark.String(address)

	media := make(map[string]starlark.Value)
	var closes []func() error
	defer func() {
		for _, close := range closes {
			_ = close()
		}
	}()
	for _, slot := range req.Recipe.Media {
		if slot.Active(req.Node, req.Recipe) {
			if req.Log != nil {
				req.Log(slot.Label + " — " + slot.Reference(req.Node))
			}
			file, close, err := f.Media(slot.Reference(req.Node))
			if err != nil {
				return fmt.Errorf("open %s: %w", slot.Label, err)
			}
			closes = append(closes, close)
			media[slot.Key] = file
		}
	}
	switchVal := starlark.Value(starlark.None)
	if req.Switch != nil {
		switchVal = vmmstar.NewSwitchValue(req.Switch)
	}
	if req.Recipe.UsesQEMU() && req.Switch != nil {
		if f.QEMUEthernet == nil {
			return errors.New("the QEMU Ethernet adapter is unavailable")
		}
		address, close, err := f.QEMUEthernet(life, req.Switch)
		if err != nil {
			return err
		}
		defer close()
		cfg["qemuPeer"] = starlark.String(address)
	}
	trustVal := starlark.Value(starlark.None)
	if trust != nil {
		trustVal = dictionary(map[string]starlark.Value{
			"sid": trust.sid, "guid": trust.guid, "address": starlark.String(trust.address), "password": starlark.String(trust.password),
		})
	}

	builtins := starlark.StringDict{}
	builtins["lab_cached_media"] = starlark.NewBuiltin("lab_cached_media", func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var sources *starlark.Dict
		var build starlark.Callable
		var preparedOnly bool
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "sources", &sources, "build", &build, "prepared_only?", &preparedOnly); err != nil {
			return nil, err
		}
		inputs := make(map[string]starlark.Value, sources.Len())
		for _, item := range sources.Items() {
			name, ok := starlark.AsString(item[0])
			if !ok || media[name] == nil {
				return nil, errors.New("cache inputs must be original media slots from this recipe")
			}
			inputs[name] = media[name]
		}
		var prepare func() (starlark.Value, error)
		if !preparedOnly || preparing {
			prepare = func() (starlark.Value, error) { return starlark.Call(thread, build, nil, nil) }
		}
		if f.Templates == nil && prepare != nil {
			return prepare()
		}
		return f.Templates.forRecipe(req.Recipe.ID).checkpoint(life, inputs, prepare)
	})
	builtins["lab_alpine_packages"] = starlark.NewBuiltin("lab_alpine_packages", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var base starlark.Tuple
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "base", &base); err != nil {
			return nil, err
		}
		ids, _ := alpineChoices(req.Node.Value(req.Recipe, "packages"))
		if len(ids) == 0 {
			return starlark.Tuple{}, nil
		}
		repository, err := f.alpine()
		if err != nil {
			return nil, err
		}
		memoryMiB, _ := starlark.AsInt32(cfg["memoryMiB"])
		return repository.materialize(life, base, ids, memoryMiB, req.Log)
	})
	builtins["lab_alpine_base"] = starlark.NewBuiltin("lab_alpine_base", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs); err != nil {
			return nil, err
		}
		repository, err := f.alpine()
		if err != nil {
			return nil, err
		}
		return repository.base(life)
	})
	builtins["lab_phase"] = starlark.NewBuiltin("lab_phase", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var phase, message string
		if err := starlark.UnpackArgs("lab_phase", args, kwargs, "phase", &phase, "message", &message); err != nil {
			return nil, err
		}
		req.Phase(phase, message)
		return starlark.None, nil
	})
	builtins["lab_reserve_account"] = starlark.NewBuiltin("lab_reserve_account", func(_ *starlark.Thread, _ *starlark.Builtin, _ starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
		if trust == nil || domain.guid != nil {
			return nil, errors.New("this guest has no live account provisioning operation")
		}
		return starlark.None, domain.reserve(apply, trust)
	})
	builtins["lab_node"] = starlark.NewBuiltin("lab_node", func(thread *starlark.Thread, _ *starlark.Builtin, _ starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
		globals, err := thread.Load(thread, req.Recipe.Module)
		if err != nil {
			return nil, err
		}
		run := globals[req.Recipe.Function]
		if run == nil {
			return nil, fmt.Errorf("recipe %s has no implementation", req.Recipe.ID)
		}
		result, err := starlark.Call(thread, run, starlark.Tuple{starlark.String(req.Recipe.ID), dictionary(cfg), dictionary(media), switchVal, starlark.String(mac), trustVal}, nil)
		if err != nil {
			return nil, err
		}
		info, ok := result.(*starlark.Dict)
		if !ok {
			return nil, errors.New("recipe did not return a machine record")
		}
		if value(info, "display") != starlark.False {
			vm, ok := value(info, "vm").(interface {
				VMMDisplay() (vmm.DisplaySource, error)
			})
			if !ok {
				return nil, errors.New("recipe did not return a display-capable machine")
			}
			display, err := vm.VMMDisplay()
			if err != nil {
				if !req.Recipe.UsesQEMU() {
					return nil, err
				}
				attrs, ok := vm.(starlark.HasAttrs)
				if !ok {
					return nil, err
				}
				display = qemuDisplay{machine: attrs, absolute: req.Recipe.AbsolutePointer}
			}
			guest.surfaces = []Surface{{ID: "desktop", Name: "Display", Kind: "display", Display: display}}
		}
		if console, ok := value(info, "console").(channel.ByteChannel); ok {
			serial := &serialConsole{link: console, changed: make(chan struct{})}
			if delay := value(info, "serial_input_delay_ms"); delay != nil {
				var ms int
				if err := starlark.AsInt(delay, &ms); err != nil || ms < 0 || ms > 1000 {
					return nil, errors.New("serial_input_delay_ms must be between zero and 1000")
				}
				serial.inputDelay = time.Duration(ms) * time.Millisecond
			}
			surface := Surface{ID: "serial", Name: "Serial console", Kind: "terminal", Terminal: serial}
			if value(info, "terminal") == starlark.String("vt220") {
				surface.Name, surface.Columns, surface.Rows = "OPA0 · VT220", 80, 24
			}
			if name, ok := starlark.AsString(value(info, "console_name")); ok && name != "" {
				surface.Name = name
			}
			guest.surfaces = append(guest.surfaces, surface)
			go serial.read()
			defer serial.link.Close()
			if patterns := readyPatterns(value(info, "ready")); len(patterns) != 0 {
				message, _ := starlark.AsString(value(info, "message"))
				if message == "" {
					message = "Operating system ready"
				}
				guest.booting.Store(true)
				go func() {
					if serial.await(life, patterns) {
						guest.booting.Store(false)
						if req.Phase != nil {
							req.Phase("running", message)
						}
					}
				}()
			}
		}
		if station, ok := value(info, "tn5250").(interface {
			Session() (*web5250.Server, string)
		}); ok {
			server, _ := station.Session()
			guest.surfaces = append([]Surface{{ID: "5250", Name: "5250 console", Kind: "tn5250", Columns: 80, Rows: 24, Station: server}}, guest.surfaces...)
		}
		if terminals, ok := value(info, "terminals").(*s390.WebTerminals); ok {
			// An ESA/390 machine runs on its own between console slices; its
			// display stations and line consoles become lab terminals.
			guest.surfaces = append(guest.surfaces, s390Surfaces(terminals)...)
			go func() { _ = terminals.Live.Run(life) }()
		}
		guest.message, _ = starlark.AsString(value(info, "message"))
		guest.address, _ = starlark.AsString(value(info, "address"))
		if settings := value(info, "https"); settings != nil {
			surface, closeWeb, err := guestHTTPS(life, hardware, guest.address, settings)
			if err != nil {
				return nil, err
			}
			defer closeWeb()
			guest.surfaces = append(guest.surfaces, surface)
		}
		if guest.message == "" {
			guest.message = req.Recipe.Hint
		}
		guest.sid, guest.guid = value(info, "domain_sid"), value(info, "domain_guid")
		if guest.sid != nil {
			guest.sid.Freeze()
		}
		if guest.guid != nil {
			guest.guid.Freeze()
		}
		if len(guest.surfaces) == 0 {
			return nil, errors.New("recipe did not provide a console or display")
		}
		// A guest with no readiness text stays starting until its display
		// has stopped changing, so a boot screen does not count as started.
		var display vmm.DisplaySource
		for _, surface := range guest.surfaces {
			if surface.Display != nil {
				display = surface.Display
			}
		}
		if display != nil && !guest.booting.Load() && req.Phase != nil {
			settle, watched, err := displayReadiness(value(info, "display_ready"))
			if err != nil {
				return nil, err
			}
			if watched {
				message := guest.message
				if message == "" {
					message = "Machine started"
				}
				guest.booting.Store(true)
				go func() {
					if awaitDisplay(life, display, settle, displaySample) {
						guest.booting.Store(false)
						req.Phase("running", message)
					}
				}()
			}
		}
		close(ready)

		provision := value(info, "provision")
		machine, _ := value(info, "vm").(starlark.HasAttrs)
		statusCheck := time.NewTicker(time.Second)
		defer statusCheck.Stop()
		var ticks <-chan time.Time
		step, stepped := value(info, "step").(starlark.Callable)
		if stepped {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			ticks = ticker.C
		}
		for {
			select {
			case <-ticks:
				if _, err := starlark.Call(thread, step, nil, nil); err != nil {
					return nil, err
				}
			case <-life.Done():
				return starlark.None, nil
			case <-statusCheck.C:
				if machine != nil {
					status, err := machine.Attr("status")
					if err != nil {
						return nil, err
					}
					if status == starlark.String("stopped") {
						return starlark.None, machineStopped(thread, machine, req.Log)
					}
				}
			case op := <-guest.commands:
				_, err := starlark.Call(thread, provision, starlark.Tuple{
					starlark.MakeInt(op.seq), starlark.String(op.name), starlark.String(op.password), starlark.MakeInt(op.op),
				}, nil)
				op.result <- displayError(err)
			}
		}
	})
	err := starfrontend.RunProgram(life, starfrontend.Program{
		Files: recipeFiles{f.Recipes}, Entry: recipeNamespace + "serve.star", Builtins: builtins, Print: req.Log,
	})
	var evaluation *starlark.EvalError
	if req.Log != nil && errors.As(err, &evaluation) {
		for _, line := range strings.Split(strings.TrimSpace(evaluation.Backtrace()), "\n") {
			req.Log(line)
		}
	}
	return err
}

type serialConsole struct {
	inputDelay time.Duration
	link       channel.ByteChannel
	mu         sync.Mutex
	writeMu    sync.Mutex
	text       []byte
	end        uint64
	changed    chan struct{}
	closed     bool
}

func (s *serialConsole) read() {
	defer func() {
		s.mu.Lock()
		s.closed = true
		close(s.changed)
		s.mu.Unlock()
	}()
	buf := make([]byte, 8192)
	for {
		var ready <-chan struct{}
		if notifier, ok := s.link.(channel.ReadNotifier); ok {
			ready = notifier.ReadReady()
		}
		n, err := s.link.Read(buf)
		if n != 0 {
			s.mu.Lock()
			s.text = append(s.text, buf[:n]...)
			s.end += uint64(n)
			if len(s.text) > 64<<10 {
				s.text = append(s.text[:0], s.text[len(s.text)-(64<<10):]...)
			}
			close(s.changed)
			s.changed = make(chan struct{})
			s.mu.Unlock()
		}
		if err != nil && !errors.Is(err, channel.ErrWouldBlock) {
			return
		}
		if n == 0 {
			if ready != nil {
				<-ready
			} else {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

func (s *serialConsole) Output(ctx context.Context, after uint64) ([]byte, uint64, error) {
	for {
		s.mu.Lock()
		end, changed, closed := s.end, s.changed, s.closed
		base := end - uint64(len(s.text))
		if after < end {
			data := append([]byte(nil), s.text[max(after, base)-base:]...)
			s.mu.Unlock()
			return data, end, nil
		}
		s.mu.Unlock()
		if closed {
			return nil, after, io.EOF
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, after, ctx.Err()
		}
	}
}

// readyPatterns reads a recipe's readiness text: a string or a list of strings.
func readyPatterns(v starlark.Value) []string {
	switch v := v.(type) {
	case starlark.String:
		return []string{string(v)}
	case *starlark.List:
		var out []string
		for i := 0; i < v.Len(); i++ {
			if text, ok := starlark.AsString(v.Index(i)); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	}
	return nil
}

// await reports whether the console printed one of the patterns before ctx
// ended. It searches output as it arrives, keeping enough to span chunks.
func (s *serialConsole) await(ctx context.Context, patterns []string) bool {
	longest := 0
	for _, p := range patterns {
		longest = max(longest, len(p))
	}
	var after uint64
	var tail []byte
	for {
		data, next, err := s.Output(ctx, after)
		if err != nil {
			return false
		}
		after = next
		tail = append(tail, data...)
		for _, p := range patterns {
			if bytes.Contains(tail, []byte(p)) {
				return true
			}
		}
		if keep := longest - 1; len(tail) > keep {
			tail = append(tail[:0], tail[len(tail)-keep:]...)
		}
	}
}

func (s *serialConsole) Text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.text)
}

func (s *serialConsole) Input(ctx context.Context, text string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	data := []byte(text)
	if s.inputDelay == 0 || len(data) < 2 {
		return channel.WriteAll(s.link, data)
	}
	tick := time.NewTicker(s.inputDelay)
	defer tick.Stop()
	for i := range data {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-tick.C:
			}
		}
		if err := channel.WriteAll(s.link, data[i:i+1]); err != nil {
			return err
		}
	}
	return nil
}

// machineStopped reads why a recipe's machine stopped. A power-off is
// logged; any other stop, such as a triple fault, fails the node with the
// backend's reason so it is not mistaken for a shutdown.
func machineStopped(thread *starlark.Thread, machine starlark.HasAttrs, log func(string)) error {
	wait, err := machine.Attr("wait")
	if err != nil {
		return nil
	}
	callable, ok := wait.(starlark.Callable)
	if !ok {
		return nil
	}
	value, err := starlark.Call(thread, callable, nil, nil)
	if err != nil {
		return nil
	}
	result, ok := value.(starlark.HasAttrs)
	if !ok {
		return nil
	}
	text := func(name string) string {
		v, _ := result.Attr(name)
		s, _ := starlark.AsString(v)
		return s
	}
	clean, _ := result.Attr("clean")
	reason, detail := text("reason"), text("detail")
	if clean == starlark.False {
		return fmt.Errorf("machine stopped: %s: %s", reason, detail)
	}
	if log != nil && reason != "" {
		log("machine stopped: " + strings.TrimSuffix(reason+": "+detail, ": "))
	}
	return nil
}
