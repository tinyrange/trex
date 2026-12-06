package labfrontend

import (
	"bytes"
	"context"
	"errors"
	"image"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tinyrange/trex/lab"
	"github.com/tinyrange/trex/vmm"
	"go.starlark.net/starlark"
)

// scriptedTerminal is a guest console that prints a login prompt, answers a
// typed line and can be made to print more.
type scriptedTerminal struct {
	mu      sync.Mutex
	text    []byte
	changed chan struct{}
}

func (c *scriptedTerminal) print(text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.text = append(c.text, text...)
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *scriptedTerminal) Text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.text)
}

func (c *scriptedTerminal) Output(ctx context.Context, after uint64) ([]byte, uint64, error) {
	for {
		c.mu.Lock()
		end, changed := uint64(len(c.text)), c.changed
		if after < end {
			data := bytes.Clone(c.text[after:])
			c.mu.Unlock()
			return data, end, nil
		}
		c.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, after, ctx.Err()
		}
	}
}

func (c *scriptedTerminal) Input(_ context.Context, text string) error {
	c.print("\x1b[1m" + strings.ToUpper(text) + "\x1b[0m# ")
	return nil
}

type scriptedGuest struct {
	terminal *scriptedTerminal
	display  *testDisplay
}

func (*scriptedGuest) Close() error { return nil }
func (g *scriptedGuest) Surfaces() []lab.Surface {
	return []lab.Surface{
		{ID: "desktop", Name: "Display", Kind: "display", Display: g.display},
		{ID: "serial", Name: "Serial console", Kind: "terminal", Terminal: g.terminal},
	}
}

type scriptedFactory struct{ guests chan *scriptedGuest }

func (f scriptedFactory) Start(_ context.Context, r lab.StartRequest) (lab.Guest, error) {
	if r.Node.Name == "Broken" {
		r.Log("media check — the disc is unreadable")
		return nil, errors.New("the image could not be built")
	}
	guest := &scriptedGuest{terminal: &scriptedTerminal{changed: make(chan struct{})}, display: &testDisplay{inputs: make(chan vmm.Input, 8)}}
	guest.terminal.print("booting\r\nlogin: ")
	f.guests <- guest
	return guest, nil
}

func TestOperatorREPLDrivesTheLabAcrossCalls(t *testing.T) {
	factory := scriptedFactory{guests: make(chan *scriptedGuest, 4)}
	manager := lab.NewManager(t.Context(), lab.Blank(), lab.Catalog(), factory, nil, nil)
	t.Cleanup(manager.Shutdown)
	app := httpApp{ctx: t.Context(), manager: manager, catalog: lab.Catalog()}
	socket := filepath.Join(t.TempDir(), "local", "lab-repl.sock")
	listener, err := listenREPL(socket)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket mode = %v, %v; want only its owner", info.Mode(), err)
	}
	if _, err := listenREPL(socket); err == nil {
		t.Fatal("a second lab took over a live REPL socket")
	}
	library := fstest.MapFS{"helpers.star": {Data: []byte("def shout(text):\n    return text.upper() + \"!\"\n")}}
	stop := app.serveREPL(t.Context(), listener, socket, library)
	closed := false
	t.Cleanup(func() {
		if !closed {
			stop()
		}
	})
	repl := func(input string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := replClient(append([]string{"-socket", socket}, args...), strings.NewReader(input), &out, io.Discard)
		return out.String(), err
	}
	run := func(source, want string) {
		t.Helper()
		got, err := repl("", "-c", source)
		if err != nil || got != want {
			t.Fatalf("%s\n= %q, %v; want %q", source, got, err, want)
		}
	}

	if _, err := repl("", "-c", "lab.wait()"); err == nil || !strings.Contains(err.Error(), "no machines to wait for") {
		t.Fatalf("wait on an empty lab = %v", err)
	}

	// One call adds a machine and starts the lab; the next ones use what it left.
	run(`d = lab.definition()
d["nodes"].append({"id": "box", "name": "Box", "recipe": "alpine", "x": 0, "y": 0, "config": {}, "media": {}})
[c["action"] + " " + c["node"] for c in lab.plan(d)["changes"]]`, `["start box"]`+"\n")
	run(`lab.apply(d)["state"]`, `"applying"`+"\n")
	run(`lab.wait()`, `{"box": "running"}`+"\n")
	guest := <-factory.guests
	run(`box = lab.node("box")
box.expect("login:")`, `"booting\nlogin:"`+"\n")
	run(`box.send("root\n")
box.expect("# ", timeout = 5)`, `" ROOT\n# "`+"\n")
	run(`box.read()`, `""`+"\n")
	guest.terminal.print("late line\r\n")
	run(`box.read(timeout = 5)`, `"late line\n"`+"\n")
	run(`box.text()`, `"booting\nlogin: ROOT\n# late line\n"`+"\n")
	run(`[box.phase, box.id, [s["id"] for s in box.surfaces]]`, `["running", "box", ["desktop", "serial"]]`+"\n")
	run(`box.log(last = 1)[0][9:]`, `"running — Machine started"`+"\n")

	// Display input and capture reach the same guest.
	run(`box.keys(["ctrl", "alt", "delete"])
len(box.screenshot()) > 8`, "True\n")
	if input := <-guest.display.inputs; input.Kind != "keys" || len(input.Keys) != 3 {
		t.Fatalf("display received %+v", input)
	}
	run(`box.screenshot()[1:4]`, `b"PNG"`+"\n")

	// Workspace modules load, prints stream, and a script comes from stdin or a file.
	if got, err := repl(`load("//helpers.star", "shout")` + "\nprint(shout(box.id))\n"); err != nil || got != "BOX!\n" {
		t.Fatalf("piped script = %q, %v", got, err)
	}
	script := filepath.Join(t.TempDir(), "probe.star")
	if err := os.WriteFile(script, []byte("print(shout('file'))\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := repl("", script); err != nil || got != "FILE!\n" {
		t.Fatalf("script file = %q, %v", got, err)
	}

	// Errors fail the call with a backtrace and leave the session usable.
	if _, err := repl("", "-c", "def broken():\n    return 1 // 0\nbroken()"); err == nil || !strings.Contains(err.Error(), "division by zero") || !strings.Contains(err.Error(), "in broken") {
		t.Fatalf("evaluation error = %v", err)
	}
	if _, err := repl("", "-c", `box.expect("never printed", timeout = 0.05)`); err == nil || !strings.Contains(err.Error(), `did not print "never printed"`) {
		t.Fatalf("expect timeout = %v", err)
	}
	if _, err := repl("", "-c", `lab.node("absent")`); err == nil || !strings.Contains(err.Error(), "no machine") {
		t.Fatalf("unknown node = %v", err)
	}
	run(`box.id`, `"box"`+"\n")

	// A second session has its own variables and its own place in the console.
	if _, err := repl("", "-session", "other", "-c", "box"); err == nil || !strings.Contains(err.Error(), "undefined: box") {
		t.Fatalf("sessions shared a variable: %v", err)
	}
	if got, err := repl("", "-session", "other", "-c", `lab.node("box").expect("login:")`); err != nil || got != `"booting\nlogin:"`+"\n" {
		t.Fatalf("second session console = %q, %v", got, err)
	}
	if list, err := repl("", "-list"); err != nil || !strings.Contains(list, "main\tidle") || !strings.Contains(list, "other\tidle") {
		t.Fatalf("sessions = %q, %v", list, err)
	}
	if _, err := repl("", "-session", "other", "-close"); err != nil {
		t.Fatal(err)
	}
	if list, _ := repl("", "-list"); strings.Contains(list, "other") {
		t.Fatalf("closed session is still listed: %q", list)
	}
	if _, err := repl("", "-session", "../x", "-c", "1"); err == nil {
		t.Fatal("a path was accepted as a session name")
	}

	// A machine that fails ends the wait with its message and log.
	run(`d = lab.definition()
d["nodes"].append({"id": "bad", "name": "Broken", "recipe": "alpine", "x": 0, "y": 0, "config": {}, "media": {}})
lab.run(d)["state"]`, `"applying"`+"\n")
	if _, err := repl("", "-c", `lab.node("bad").wait(timeout = 5)`); err == nil ||
		!strings.Contains(err.Error(), "bad is failed, not running: the image could not be built") || !strings.Contains(err.Error(), "the disc is unreadable") {
		t.Fatalf("failed machine = %v", err)
	}

	// A machine the failed operation never reached is reported, not skipped.
	run(`lab.stop()["state"]`, `"stopping"`+"\n")
	run(`lab.wait("stopped", nodes = ["box"])`, `{"box": "stopped"}`+"\n")
	run(`d["nodes"] = [d["nodes"][1], dict(d["nodes"][0], id = "later")]
lab.run(d)["state"]`, `"applying"`+"\n")
	if _, err := repl("", "-c", `lab.wait(timeout = 5)`); err == nil || !strings.Contains(err.Error(), "bad is failed") {
		t.Fatalf("wait after a failed operation = %v", err)
	}
	if _, err := repl("", "-c", `lab.node("later").wait(timeout = 5)`); err == nil || !strings.Contains(err.Error(), "later is stopped, not running: the lab operation failed") {
		t.Fatalf("machine after the failed one = %v", err)
	}
	run(`d["nodes"] = [dict(d["nodes"][1], id = "box")]
lab.run(d)["state"]`, `"applying"`+"\n")
	run(`lab.wait()`, `{"box": "running"}`+"\n")
	<-factory.guests

	// Stopping the lab is visible to the session, and the node handle survives.
	run(`lab.stop()["state"]`, `"stopping"`+"\n")
	run(`lab.wait("stopped", nodes = ["box"])
box.phase`, `"stopped"`+"\n")
	if _, err := repl("", "-c", `box.send("x")`); err == nil || !strings.Contains(err.Error(), "box has no running terminal or display (it is stopped)") {
		t.Fatalf("input to a stopped machine = %v", err)
	}

	stop()
	closed = true
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket was left behind: %v", err)
	}
	if _, err := repl("", "-c", "1"); err == nil || !strings.Contains(err.Error(), "start the lab with -repl") {
		t.Fatalf("stopped lab = %v", err)
	}
}

func TestOperatorREPLInterruptKeepsSession(t *testing.T) {
	manager := lab.NewManager(t.Context(), lab.Blank(), lab.Catalog(), scriptedFactory{}, nil, nil)
	t.Cleanup(manager.Shutdown)
	app := httpApp{ctx: t.Context(), manager: manager, catalog: lab.Catalog()}
	sessions := &replServer{ctx: t.Context(), files: fstest.MapFS{}, sessions: map[string]*replSession{}, builtins: func() starlark.StringDict {
		return starlark.StringDict{"lab": app.sessionModule()}
	}}
	t.Cleanup(sessions.close)
	session, err := sessions.session("main")
	if err != nil {
		t.Fatal(err)
	}
	if err := session.runtime.Eval(t.Context(), "kept = 3", io.Discard); err != nil {
		t.Fatal(err)
	}
	// A wait blocked inside the lab ends when its caller goes away.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = session.runtime.Eval(ctx, `lab.wait("running", nodes = ["ghost"], timeout = 60)`, io.Discard)
	if err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("abandoned wait returned %v after %s", err, time.Since(started))
	}
	var out bytes.Buffer
	if err := session.runtime.Eval(t.Context(), "kept", &out); err != nil || out.String() != "3\n" {
		t.Fatalf("after interrupt = %q, %v", out.String(), err)
	}
}

// keyDisplay accepts key chords only, as the PC display backend does.
type keyDisplay struct{ chords [][]string }

func (*keyDisplay) Capture(context.Context) (*image.RGBA, error) { return nil, nil }
func (d *keyDisplay) Input(_ context.Context, input vmm.Input) error {
	if input.Kind != "keys" {
		return errors.New("key chords only")
	}
	d.chords = append(d.chords, input.Keys)
	return nil
}

func TestTextIsTypedAsKeysOnKeyOnlyDisplays(t *testing.T) {
	display := &keyDisplay{}
	if err := typeKeys(t.Context(), display, "Dir C:\\ >a_1!\r\n"); err != nil {
		t.Fatal(err)
	}
	var typed []string
	for _, chord := range display.chords {
		typed = append(typed, strings.Join(chord, "+"))
	}
	want := "shift+d i r spc shift+c shift+semicolon backslash spc shift+dot a shift+minus 1 shift+1 ret"
	if got := strings.Join(typed, " "); got != want {
		t.Fatalf("typed %s\n want %s", got, want)
	}
	display.chords = nil
	if err := typeKeys(t.Context(), display, "naïve"); err == nil || len(display.chords) != 0 {
		t.Fatalf("an untypable character was accepted: %v, %v", err, display.chords)
	}
}
