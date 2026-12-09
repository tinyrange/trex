package labfrontend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	"github.com/tinyrange/trex/lab"
	"github.com/tinyrange/trex/script/policy"
	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

// labSession is the "lab" namespace of one operator session: the editor's
// operations on the running lab, plus waiting and console access that a
// script needs in place of a person watching the page.
type labSession struct {
	app httpApp

	mu      sync.Mutex
	cursors map[lab.Terminal]*consoleCursor
}

// consoleCursor is how far a session has read one console, and the output
// it has received and not yet returned.
type consoleCursor struct {
	after   uint64
	pending []byte
}

const (
	sessionPoll        = 200 * time.Millisecond
	sessionPendingText = 1 << 20
)

type sessionBuiltin = func(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error)

func builtin(name string, run sessionBuiltin) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(t *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		return run(starfrontend.EvaluationContext(t), b, args, kwargs)
	})
}

// sessionModule builds the namespace for one session. Console cursors belong
// to the session, so two sessions read the same console independently.
func (a httpApp) sessionModule() *starlarkstruct.Module {
	s := &labSession{app: a, cursors: make(map[lab.Terminal]*consoleCursor)}
	definition := func(name string, call func(lab.Definition) (any, error)) *starlark.Builtin {
		return builtin(name, func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var value starlark.Value
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "definition", &value); err != nil {
				return nil, err
			}
			var d lab.Definition
			if err := policy.Decode(value, &d); err != nil {
				return nil, fmt.Errorf("%s: %w", b.Name(), err)
			}
			if err := a.encodePasswords(d); err != nil {
				return nil, err
			}
			result, err := call(d)
			if err != nil {
				return nil, err
			}
			return policy.Value(result)
		})
	}
	return &starlarkstruct.Module{Name: "lab", Members: starlark.StringDict{
		"view": builtin("view", func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			return policy.Value(a.manager.View())
		}),
		"definition": builtin("definition", func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			return policy.Value(a.manager.View().Definition)
		}),
		"recipes": builtin("recipes", s.recipes),
		"recipe":  builtin("recipe", s.recipe),
		"plan":    definition("plan", func(d lab.Definition) (any, error) { return a.manager.Plan(d), nil }),
		"save":    definition("save", func(d lab.Definition) (any, error) { return a.manager.Save(d) }),
		"apply":   definition("apply", func(d lab.Definition) (any, error) { return a.manager.Apply(d) }),
		"run":     definition("run", func(d lab.Definition) (any, error) { return a.manager.Run(d) }),
		"stop": builtin("stop", func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			return policy.Value(a.manager.Stop())
		}),
		"wait": builtin("wait", s.wait),
		"node": builtin("node", func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var id string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "id", &id); err != nil {
				return nil, err
			}
			// A machine may be in the saved draft, running, or only named by
			// an operation that has not reached it yet.
			view := a.manager.View()
			_, known := view.Definition.Node(id)
			if _, running := view.Nodes[id]; running {
				known = true
			}
			known = known || slices.ContainsFunc(view.Operation, func(c lab.Change) bool { return c.Node == id })
			if !known {
				return nil, fmt.Errorf("node: the lab has no machine %q", id)
			}
			return &sessionNode{session: s, id: id}, nil
		}),
	}}
}

// recipes lists the catalog compactly; recipe returns one entry in full.
func (s *labSession) recipes(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var query string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "query?", &query); err != nil {
		return nil, err
	}
	type entry struct {
		ID       string   `json:"id"`
		Title    string   `json:"title"`
		Family   string   `json:"family"`
		Media    []string `json:"media"`
		Verified string   `json:"verified,omitempty"`
		Blocked  string   `json:"blocked,omitempty"`
	}
	query = strings.ToLower(query)
	out := []entry{}
	for _, r := range s.app.catalog {
		if query != "" && !strings.Contains(strings.ToLower(r.ID+"\n"+r.Title+"\n"+r.Family+"\n"+r.Group), query) {
			continue
		}
		e := entry{ID: r.ID, Title: r.Title, Family: r.Family, Media: []string{}, Verified: r.Verified, Blocked: r.Blocked}
		for _, slot := range r.Media {
			e.Media = append(e.Media, slot.Key)
		}
		out = append(out, e)
	}
	return policy.Value(out)
}

func (s *labSession) recipe(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "id", &id); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(s.app.catalog, func(r lab.Recipe) bool { return r.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("recipe: the catalog has no %q", id)
	}
	return policy.Value(s.app.catalog[i])
}

// timeout reads an optional number of seconds.
func timeout(seconds starlark.Value, fallback float64) (time.Duration, error) {
	value := fallback
	if seconds != nil && seconds != starlark.None {
		given, ok := starlark.AsFloat(seconds)
		if !ok {
			return 0, errors.New("timeout must be a number of seconds")
		}
		value = given
	}
	if value < 0 || value > 24*3600 {
		return 0, errors.New("timeout must be between 0 seconds and one day")
	}
	return time.Duration(value * float64(time.Second)), nil
}

// wait blocks until every named machine, or every machine the lab is
// bringing up, is in the wanted phase. A machine that fails or stops first
// ends the wait with its message and last log lines.
func (s *labSession) wait(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	phase := "running"
	var names, seconds starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "phase?", &phase, "nodes?", &names, "timeout?", &seconds); err != nil {
		return nil, err
	}
	var ids []string
	if names != nil && names != starlark.None {
		if err := policy.Decode(names, &ids); err != nil {
			return nil, errors.New("wait: nodes must be a list of machine IDs")
		}
	}
	limit, err := timeout(seconds, 600)
	if err != nil {
		return nil, fmt.Errorf("wait: %w", err)
	}
	phases, err := s.waitPhase(ctx, ids, phase, limit)
	if err != nil {
		return nil, fmt.Errorf("wait: %w", err)
	}
	return policy.Value(phases)
}

func (s *labSession) waitPhase(ctx context.Context, ids []string, phase string, limit time.Duration) (map[string]string, error) {
	if !slices.Contains([]string{"preparing", "booting", "starting", "running", "stopped"}, phase) {
		return nil, fmt.Errorf("unknown phase %q", phase)
	}
	deadline := time.Now().Add(limit)
	ticker := time.NewTicker(sessionPoll)
	defer ticker.Stop()
	for {
		view := s.app.manager.View()
		busy := view.State == "applying" || view.State == "stopping"
		targets := ids
		if targets == nil {
			// Every machine of the running lab, and those the latest operation
			// set out to start, so one it never reached is reported.
			if view.Applied != nil {
				for _, n := range view.Applied.Nodes {
					targets = append(targets, n.ID)
				}
			}
			for _, change := range view.Operation {
				if change.Action != "stop" && !slices.Contains(targets, change.Node) {
					targets = append(targets, change.Node)
				}
			}
			sort.Strings(targets)
			if len(targets) == 0 {
				return nil, errors.New("the lab has no machines to wait for; apply or run a definition first")
			}
		}
		phases := make(map[string]string, len(targets))
		pending := ""
		for _, id := range targets {
			node := view.Nodes[id]
			current := node.Phase
			if current == "" {
				current = "stopped"
			}
			phases[id] = current
			if current == phase {
				continue
			}
			// A stopped machine can only change while the lab is working on it.
			if current == "failed" || (current == "stopped" && !busy) {
				detail := node.Message
				if detail == "" && view.Error != "" {
					detail = "the lab operation failed: " + view.Error
				}
				if detail == "" {
					detail = "the lab is not starting it"
				}
				return nil, fmt.Errorf("%s is %s, not %s: %s%s", id, current, phase, detail, logTail(node.Log, 8))
			}
			pending = id
		}
		if pending == "" {
			return phases, nil
		}
		if !time.Now().Before(deadline) {
			node := view.Nodes[pending]
			detail := node.Message
			if node.Activity != "" {
				detail += " — " + node.Activity
			}
			return nil, fmt.Errorf("%s is still %s after %s: %s", pending, phases[pending], limit, detail)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func logTail(log []string, n int) string {
	if len(log) == 0 {
		return ""
	}
	return "\n" + strings.Join(log[max(0, len(log)-n):], "\n")
}

// sessionNode is one machine of the lab. It names the machine, so it stays
// usable when the machine is stopped, rebuilt or started again.
type sessionNode struct {
	session *labSession
	id      string
}

func (n *sessionNode) String() string        { return "lab.node(" + starlark.String(n.id).String() + ")" }
func (n *sessionNode) Type() string          { return "lab.node" }
func (n *sessionNode) Freeze()               {}
func (n *sessionNode) Truth() starlark.Bool  { return true }
func (n *sessionNode) Hash() (uint32, error) { return starlark.String(n.id).Hash() }

var sessionNodeAttrs = []string{"activity", "address", "expect", "expose", "id", "input", "keys", "log", "message", "phase", "read", "screenshot", "send", "surfaces", "text", "view", "wait"}

func (n *sessionNode) AttrNames() []string { return sessionNodeAttrs }

func (n *sessionNode) Attr(name string) (starlark.Value, error) {
	view, _ := n.session.app.manager.Node(n.id)
	switch name {
	case "id":
		return starlark.String(n.id), nil
	case "phase":
		if view.Phase == "" {
			return starlark.String("stopped"), nil
		}
		return starlark.String(view.Phase), nil
	case "message":
		return starlark.String(view.Message), nil
	case "activity":
		return starlark.String(view.Activity), nil
	case "address":
		return starlark.String(view.Address), nil
	case "surfaces":
		return policy.Value(append([]lab.Surface{}, view.Surfaces...))
	case "view":
		return builtin("view", func(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			view, _ := n.session.app.manager.Node(n.id)
			return policy.Value(view)
		}), nil
	case "log":
		return builtin("log", n.log), nil
	case "wait":
		return builtin("wait", n.wait), nil
	case "text":
		return builtin("text", n.text), nil
	case "read":
		return builtin("read", n.read), nil
	case "expect":
		return builtin("expect", n.expect), nil
	case "send":
		return builtin("send", n.send), nil
	case "keys":
		return builtin("keys", n.keys), nil
	case "input":
		return builtin("input", n.input), nil
	case "screenshot":
		return builtin("screenshot", n.screenshot), nil
	case "expose":
		return builtin("expose", n.expose), nil
	}
	return nil, nil
}

func (n *sessionNode) wait(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	phase := "running"
	var seconds starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "phase?", &phase, "timeout?", &seconds); err != nil {
		return nil, err
	}
	limit, err := timeout(seconds, 600)
	if err != nil {
		return nil, fmt.Errorf("wait: %w", err)
	}
	if _, err := n.session.waitPhase(ctx, []string{n.id}, phase, limit); err != nil {
		return nil, fmt.Errorf("wait: %w", err)
	}
	view, _ := n.session.app.manager.Node(n.id)
	return policy.Value(view)
}

// log returns the retained log, each entry prefixed with its time of day.
func (n *sessionNode) log(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	last := 0
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "last?", &last); err != nil {
		return nil, err
	}
	entries, _ := n.session.app.manager.Log(n.id)
	if last > 0 && last < len(entries) {
		entries = entries[len(entries)-last:]
	}
	lines := make([]starlark.Value, len(entries))
	for i, entry := range entries {
		line := entry.Text
		if !entry.Time.IsZero() {
			line = entry.Time.Format("15:04:05") + " " + line
		}
		lines[i] = starlark.String(line)
	}
	return starlark.NewList(lines), nil
}

// surface finds a running surface by ID, or the first that fits.
func (n *sessionNode) surface(id string, fits func(lab.Surface) bool, wanted string) (lab.Surface, error) {
	view, _ := n.session.app.manager.Node(n.id)
	for _, surface := range view.Surfaces {
		if fits(surface) && (id == "" || surface.ID == id) {
			return surface, nil
		}
	}
	if id != "" {
		return lab.Surface{}, fmt.Errorf("%s has no running %s %q", n.id, wanted, id)
	}
	phase := view.Phase
	if phase == "" {
		phase = "stopped"
	}
	return lab.Surface{}, fmt.Errorf("%s has no running %s (it is %s)", n.id, wanted, phase)
}

func (n *sessionNode) terminal(id string) (lab.Terminal, error) {
	surface, err := n.surface(id, func(s lab.Surface) bool { return s.Terminal != nil }, "terminal")
	return surface.Terminal, err
}

func (n *sessionNode) display(id string) (vmm.DisplaySource, error) {
	surface, err := n.surface(id, func(s lab.Surface) bool { return s.Display != nil }, "display")
	return surface.Display, err
}

func (n *sessionNode) text(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "surface?", &id); err != nil {
		return nil, err
	}
	terminal, err := n.terminal(id)
	if err != nil {
		return nil, fmt.Errorf("text: %w", err)
	}
	return starlark.String(lab.PlainText(terminal.Text())), nil
}

// receive adds the console output that arrives within wait to the cursor.
// It returns false when the console has closed or ctx has ended.
func (s *labSession) receive(ctx context.Context, terminal lab.Terminal, wait time.Duration) (*consoleCursor, bool) {
	s.mu.Lock()
	cursor := s.cursors[terminal]
	if cursor == nil {
		cursor = &consoleCursor{}
		s.cursors[terminal] = cursor
	}
	after := cursor.after
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	data, next, err := terminal.Output(ctx, after)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && cursor.after == after {
		cursor.after = next
		cursor.pending = append(cursor.pending, data...)
		if extra := len(cursor.pending) - sessionPendingText; extra > 0 {
			cursor.pending = append(cursor.pending[:0], cursor.pending[extra:]...)
		}
	}
	return cursor, err == nil || errors.Is(err, context.DeadlineExceeded)
}

// take removes and returns the first n bytes of a cursor's pending output.
func (s *labSession) take(cursor *consoleCursor, n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n = min(n, len(cursor.pending))
	text := string(cursor.pending[:n])
	cursor.pending = append(cursor.pending[:0], cursor.pending[n:]...)
	return text
}

// read returns the console output since this session last read it.
func (n *sessionNode) read(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var id string
	var seconds starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "surface?", &id, "timeout?", &seconds); err != nil {
		return nil, err
	}
	limit, err := timeout(seconds, 0)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	terminal, err := n.terminal(id)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	cursor, _ := n.session.receive(ctx, terminal, max(limit, 20*time.Millisecond))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return starlark.String(lab.PlainText(n.session.take(cursor, sessionPendingText))), nil
}

// expect waits for one of the given texts in the console output this session
// has not read, and returns the output up to and including it.
func (n *sessionNode) expect(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var wanted, seconds starlark.Value
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &wanted, "surface?", &id, "timeout?", &seconds); err != nil {
		return nil, err
	}
	var patterns []string
	if text, ok := starlark.AsString(wanted); ok {
		patterns = []string{text}
	} else if err := policy.Decode(wanted, &patterns); err != nil {
		return nil, errors.New("expect: text must be a string or a list of strings")
	}
	if len(patterns) == 0 || slices.Contains(patterns, "") {
		return nil, errors.New("expect: text must not be empty")
	}
	limit, err := timeout(seconds, 60)
	if err != nil {
		return nil, fmt.Errorf("expect: %w", err)
	}
	terminal, err := n.terminal(id)
	if err != nil {
		return nil, fmt.Errorf("expect: %w", err)
	}
	deadline := time.Now().Add(limit)
	for {
		cursor, open := n.session.receive(ctx, terminal, min(sessionPoll, max(time.Until(deadline), time.Millisecond)))
		n.session.mu.Lock()
		end := -1
		for _, pattern := range patterns {
			if i := bytes.Index(cursor.pending, []byte(pattern)); i >= 0 && (end < 0 || i+len(pattern) < end) {
				end = i + len(pattern)
			}
		}
		seen := string(cursor.pending)
		n.session.mu.Unlock()
		if end >= 0 {
			return starlark.String(lab.PlainText(n.session.take(cursor, end))), nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !open || !time.Now().Before(deadline) {
			reason := fmt.Sprintf("after %s", limit)
			if !open {
				reason = "before the console closed"
			}
			tail := lab.PlainText(seen)
			if len(tail) > 2000 {
				tail = "…" + strings.ToValidUTF8(tail[len(tail)-2000:], "")
			}
			return nil, fmt.Errorf("expect: %s did not print %s %s; unread output:\n%s", n.id, quoted(patterns), reason, tail)
		}
	}
}

func quoted(patterns []string) string {
	out := make([]string, len(patterns))
	for i, pattern := range patterns {
		out[i] = starlark.String(pattern).String()
	}
	return strings.Join(out, " or ")
}

// send types text on a terminal, or on the keyboard of a display.
func (n *sessionNode) send(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var text, id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &text, "surface?", &id); err != nil {
		return nil, err
	}
	if len(text) > 4096 {
		return nil, errors.New("send: send at most 4096 bytes at a time")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Unless a surface is named, a terminal is preferred to the display.
	surface, err := n.surface(id, func(s lab.Surface) bool { return s.Terminal != nil }, "terminal")
	if err != nil {
		surface, err = n.surface(id, func(s lab.Surface) bool { return s.Display != nil }, "terminal or display")
	}
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	if surface.Terminal != nil {
		err = surface.Terminal.Input(ctx, text)
	} else if err = surface.Display.Input(ctx, vmm.Input{Kind: "text", Text: text}); err != nil {
		// A display that takes only key transitions is typed on key by key.
		err = typeKeys(ctx, surface.Display, text)
	}
	if err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	return starlark.None, nil
}

// usKeys names the key, and whether Shift is held, for each character a US
// keyboard types. The names are those the display backends share.
var usKeys = func() map[rune][]string {
	keys := map[rune][]string{' ': {"spc"}, '\n': {"ret"}, '\r': {"ret"}, '\t': {"tab"}, '\b': {"backspace"}, 0x1b: {"esc"}}
	for c := 'a'; c <= 'z'; c++ {
		keys[c] = []string{string(c)}
		keys[c-'a'+'A'] = []string{"shift", string(c)}
	}
	for i, shifted := range ")!@#$%^&*(" {
		keys[rune('0'+i)] = []string{string(rune('0' + i))}
		keys[shifted] = []string{"shift", string(rune('0' + i))}
	}
	for name, pair := range map[string]string{"minus": "-_", "equal": "=+", "bracket_left": "[{", "bracket_right": "]}", "semicolon": ";:",
		"apostrophe": "'\"", "grave_accent": "`~", "backslash": "\\|", "comma": ",<", "dot": ".>", "slash": "/?"} {
		keys[rune(pair[0])] = []string{name}
		keys[rune(pair[1])] = []string{"shift", name}
	}
	return keys
}()

func typeKeys(ctx context.Context, display vmm.DisplaySource, text string) error {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, c := range text {
		if _, ok := usKeys[c]; !ok {
			return fmt.Errorf("this display takes key presses, and a US keyboard has no key for %q", c)
		}
	}
	for _, c := range text {
		if err := display.Input(ctx, vmm.Input{Kind: "keys", Keys: usKeys[c]}); err != nil {
			return err
		}
		// Old keyboard handlers drop keys that arrive faster than a person types.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil
}

// keys presses a chord on the display's keyboard, such as ["ctrl", "alt", "delete"].
func (n *sessionNode) keys(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var chord starlark.Value
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "keys", &chord, "surface?", &id); err != nil {
		return nil, err
	}
	var keys []string
	if key, ok := starlark.AsString(chord); ok {
		keys = []string{key}
	} else if err := policy.Decode(chord, &keys); err != nil {
		return nil, errors.New("keys: name one key or a list of keys")
	}
	return n.displayInput(ctx, id, vmm.Input{Kind: "keys", Keys: keys})
}

// input sends one display event in the editor's own form, for pointer
// movement and single key transitions.
func (n *sessionNode) input(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var event starlark.Value
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "event", &event, "surface?", &id); err != nil {
		return nil, err
	}
	var input vmm.Input
	if err := policy.Decode(event, &input); err != nil {
		return nil, fmt.Errorf("input: %w", err)
	}
	return n.displayInput(ctx, id, input)
}

func (n *sessionNode) displayInput(ctx context.Context, id string, input vmm.Input) (starlark.Value, error) {
	if !validInputSize(input) || !slices.Contains([]string{"key", "keys", "pointer", "text"}, input.Kind) {
		return nil, errors.New("unsupported display input")
	}
	display, err := n.display(id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := display.Input(ctx, input); err != nil {
		return nil, err
	}
	return starlark.None, nil
}

// screenshot returns the display's current picture as PNG bytes.
func (n *sessionNode) screenshot(ctx context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var id string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "surface?", &id); err != nil {
		return nil, err
	}
	display, err := n.display(id)
	if err != nil {
		return nil, fmt.Errorf("screenshot: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	frame, err := display.Capture(ctx)
	if err != nil {
		return nil, fmt.Errorf("screenshot: %s: %w", n.id, err)
	}
	if frame == nil {
		return nil, fmt.Errorf("screenshot: %s has not drawn its display yet", n.id)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, frame); err != nil {
		return nil, err
	}
	return starlark.Bytes(out.String()), nil
}

// expose publishes guest TCP ports on the lab host and returns the services.
func (n *sessionNode) expose(_ context.Context, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "ports", &value); err != nil {
		return nil, err
	}
	var ports []int
	if err := policy.Decode(value, &ports); err != nil {
		return nil, errors.New("expose: ports must be a list of TCP port numbers")
	}
	view, err := n.session.app.manager.SetExpose(n.id, ports)
	if err != nil {
		return nil, fmt.Errorf("expose: %w", err)
	}
	return policy.Value(view.Nodes[n.id].Services)
}
