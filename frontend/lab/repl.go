package labfrontend

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	"go.starlark.net/starlark"
)

// defaultREPLSocket is where a lab started with -repl listens, under -root.
const defaultREPLSocket = "local/lab-repl.sock"

const (
	maxREPLSessions = 16
	maxREPLChunk    = 8 << 20
)

var replSessionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// replServer keeps the Starlark sessions of a lab's operator REPL. A session
// holds its globals, and anything they refer to, until it is closed or the
// lab stops, so a caller can send one chunk per connection.
type replServer struct {
	ctx      context.Context
	files    fs.FS
	builtins func() starlark.StringDict

	mu       sync.Mutex
	sessions map[string]*replSession
}

type replSession struct {
	runtime *starfrontend.Session
	created time.Time

	mu          sync.Mutex
	evaluations int
	running     int
}

// replEvent is one line of an evaluation's response stream.
type replEvent struct {
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
	Done   bool   `json:"done,omitempty"`
}

type replSessionInfo struct {
	Name        string    `json:"name"`
	Created     time.Time `json:"created"`
	Evaluations int       `json:"evaluations"`
	Busy        bool      `json:"busy"`
}

func (s *replServer) session(name string) (*replSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[name]; session != nil {
		return session, nil
	}
	if len(s.sessions) >= maxREPLSessions {
		return nil, fmt.Errorf("the lab already has %d sessions; close one first", maxREPLSessions)
	}
	runtime, err := starfrontend.Program{Files: s.files, Builtins: s.builtins()}.OpenSession(s.ctx)
	if err != nil {
		return nil, err
	}
	session := &replSession{runtime: runtime, created: time.Now()}
	s.sessions[name] = session
	return session, nil
}

func (s *replServer) close() {
	s.mu.Lock()
	sessions := s.sessions
	s.sessions = map[string]*replSession{}
	s.mu.Unlock()
	for _, session := range sessions {
		_ = session.runtime.Close()
	}
}

func (s *replServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sessions", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		list := make([]replSessionInfo, 0, len(s.sessions))
		for name, session := range s.sessions {
			session.mu.Lock()
			list = append(list, replSessionInfo{Name: name, Created: session.created, Evaluations: session.evaluations, Busy: session.running != 0})
			session.mu.Unlock()
		}
		s.mu.Unlock()
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		reply(w, list)
	})
	mux.HandleFunc("DELETE /sessions/{name}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		session := s.sessions[r.PathValue("name")]
		delete(s.sessions, r.PathValue("name"))
		s.mu.Unlock()
		if session == nil {
			http.Error(w, "No such session.", http.StatusNotFound)
			return
		}
		if err := session.runtime.Close(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /sessions/{name}/eval", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !replSessionName.MatchString(name) {
			http.Error(w, "Name a session with up to 64 letters, digits, dots, hyphens or underscores.", http.StatusBadRequest)
			return
		}
		source, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxREPLChunk))
		if err != nil {
			http.Error(w, "The chunk is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		session, err := s.session(name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		stream := &replStream{out: json.NewEncoder(w), flush: http.NewResponseController(w)}
		stream.send(replEvent{}) // Commit the response so the caller sees output as it is printed.
		session.mu.Lock()
		session.evaluations++
		session.running++
		session.mu.Unlock()
		err = session.runtime.Eval(r.Context(), string(source), stream)
		session.mu.Lock()
		session.running--
		session.mu.Unlock()
		final := replEvent{Done: true}
		if err != nil {
			final.Error = starfrontend.ErrorText(err)
		}
		stream.send(final)
	})
	return mux
}

// replStream writes each piece of output as one event and flushes it.
type replStream struct {
	mu    sync.Mutex
	out   *json.Encoder
	flush *http.ResponseController
}

func (s *replStream) send(event replEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.out.Encode(event)
	_ = s.flush.Flush()
}

func (s *replStream) Write(p []byte) (int, error) {
	s.send(replEvent{Output: string(p)})
	return len(p), nil
}

// listenREPL binds the operator socket so that only this user can connect.
// The socket is created inside a private directory and moved into place once
// its mode is set, so it is never reachable with the process's default mode.
func listenREPL(path string) (net.Listener, error) {
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		conn.Close()
		return nil, fmt.Errorf("another lab is already serving its REPL at %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	private, err := os.MkdirTemp(filepath.Dir(path), ".lab-repl-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(private)
	staged := filepath.Join(private, "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen for the lab REPL at %s: %w", path, err)
	}
	listener.SetUnlinkOnClose(false)
	if err = os.Chmod(staged, 0600); err == nil {
		err = os.Rename(staged, path)
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// serveREPL serves the operator REPL on listener until ctx ends, then closes
// every session and removes the socket.
func (a httpApp) serveREPL(ctx context.Context, listener net.Listener, path string, files fs.FS) func() {
	sessions := &replServer{ctx: ctx, files: files, sessions: map[string]*replSession{},
		builtins: func() starlark.StringDict { return starlark.StringDict{"lab": a.sessionModule()} }}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: sessions.handler()}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(listener)
	}()
	return func() {
		_ = server.Close()
		<-served
		sessions.close()
		_ = os.Remove(path)
	}
}

// replClient is "lab repl": it sends Starlark to a session of a running lab.
func replClient(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("lab repl", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", ".", "Workspace of the running lab")
	socket := flags.String("socket", "", "REPL socket of the running lab (default "+defaultREPLSocket+" in the workspace)")
	name := flags.String("session", "main", "Session whose variables this call uses")
	code := flags.String("c", "", "Run this Starlark and exit")
	list := flags.Bool("list", false, "List the lab's sessions")
	end := flags.Bool("close", false, "Close the session and release what it holds")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: lab repl [flags] [script.star | -]")
		fmt.Fprintln(stderr, "Runs Starlark in a session of the lab started with -repl. A session keeps its")
		fmt.Fprintln(stderr, "variables between calls. With no script and a terminal, it prompts.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 1 || (*code != "" && flags.NArg() != 0) {
		flags.Usage()
		return errors.New("give one script, -c, or neither")
	}
	path := *socket
	if path == "" {
		path = workspacePath(*root, defaultREPLSocket)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	base := "http://lab/sessions"
	target := base + "/" + url.PathEscape(*name)
	call := func(ctx context.Context, method, address, body string) (*http.Response, error) {
		request, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			var dial *net.OpError
			if errors.As(err, &dial) && dial.Op == "dial" {
				return nil, fmt.Errorf("no lab REPL at %s; start the lab with -repl", path)
			}
			return nil, err
		}
		if response.StatusCode >= 300 {
			message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			response.Body.Close()
			return nil, errors.New(strings.TrimSpace(string(message)))
		}
		return response, nil
	}
	eval := func(ctx context.Context, source string) error {
		response, err := call(ctx, "POST", target+"/eval", source)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		events := json.NewDecoder(response.Body)
		for {
			var event replEvent
			if err := events.Decode(&event); err != nil {
				if ctx.Err() != nil {
					return errors.New("interrupted")
				}
				return errors.New("the lab closed the session")
			}
			_, _ = io.WriteString(stdout, event.Output)
			if event.Done {
				if event.Error != "" {
					return errors.New(event.Error)
				}
				return nil
			}
		}
	}
	ctx := context.Background()
	switch {
	case *list:
		response, err := call(ctx, "GET", base, "")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		var sessions []replSessionInfo
		if err := json.NewDecoder(response.Body).Decode(&sessions); err != nil {
			return err
		}
		for _, session := range sessions {
			state := "idle"
			if session.Busy {
				state = "busy"
			}
			fmt.Fprintf(stdout, "%s\t%s\t%d evaluations\tsince %s\n", session.Name, state, session.Evaluations, session.Created.Format(time.DateTime))
		}
		return nil
	case *end:
		response, err := call(ctx, "DELETE", target, "")
		if err != nil {
			return err
		}
		return response.Body.Close()
	case *code != "":
		return interruptible(ctx, func(ctx context.Context) error { return eval(ctx, *code) })
	}
	input := stdin
	if flags.NArg() == 1 && flags.Arg(0) != "-" {
		source, err := os.ReadFile(flags.Arg(0))
		if err != nil {
			return err
		}
		return interruptible(ctx, func(ctx context.Context) error { return eval(ctx, string(source)) })
	}
	if file, ok := input.(*os.File); ok && flags.NArg() == 0 {
		if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return replPrompt(ctx, file, stdout, stderr, eval)
		}
	}
	source, err := io.ReadAll(io.LimitReader(input, maxREPLChunk+1))
	if err != nil {
		return err
	}
	return interruptible(ctx, func(ctx context.Context) error { return eval(ctx, string(source)) })
}

// interruptible lets Ctrl-C abandon the running chunk; the session keeps its state.
func interruptible(ctx context.Context, run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	return run(ctx)
}

// replPrompt reads statements from a terminal until end of input. An error
// in one statement is shown and the prompt continues.
func replPrompt(ctx context.Context, input io.Reader, stdout, stderr io.Writer, eval func(context.Context, string) error) error {
	lines := bufio.NewReader(input)
	for {
		prompt := ">>> "
		source, err := starfrontend.ReadStatement(func() ([]byte, error) {
			_, _ = io.WriteString(stdout, prompt)
			prompt = "... "
			line, err := lines.ReadBytes('\n')
			if len(line) != 0 && errors.Is(err, io.EOF) {
				return append(line, '\n'), nil
			}
			return line, err
		})
		if errors.Is(err, io.EOF) {
			_, _ = io.WriteString(stdout, "\n")
			return nil
		}
		if err == nil && strings.TrimSpace(source) != "" {
			err = interruptible(ctx, func(ctx context.Context) error { return eval(ctx, source) })
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
	}
}
