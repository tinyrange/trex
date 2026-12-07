package sshproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/tinyrange/trex/channel"
	"golang.org/x/crypto/ssh"
)

// OpenStream opens one caller-owned duplex byte channel. Closing it must
// interrupt blocked reads and writes without closing the gateway.
type OpenStream func(context.Context) (channel.ByteChannel, error)

type terminalTarget struct {
	open      OpenStream
	telnet    bool
	exclusive sync.Mutex
}

func Serial(open OpenStream) Target { return &terminalTarget{open: open} }

func Telnet(open OpenStream) Target { return &terminalTarget{open: open, telnet: true} }

type terminalSize struct {
	Columns, Rows, Width, Height uint32
}

type terminalSettings struct {
	Term string
	terminalSize
}

func (t *terminalTarget) serve(ctx context.Context, stream ssh.Channel, requests <-chan *ssh.Request) error {
	settings := terminalSettings{Term: "dumb", terminalSize: terminalSize{Columns: 80, Rows: 24}}
	for request := range requests {
		switch request.Type {
		case "pty-req":
			var pty struct {
				Term                         string
				Columns, Rows, Width, Height uint32
				Modes                        string
			}
			ok := ssh.Unmarshal(request.Payload, &pty) == nil && validTerminal(pty.Term)
			if ok {
				settings.Term = pty.Term
				settings.terminalSize = terminalSize{pty.Columns, pty.Rows, pty.Width, pty.Height}
			}
			_ = request.Reply(ok, nil)
		case "window-change":
			var size terminalSize
			ok := ssh.Unmarshal(request.Payload, &size) == nil
			if ok {
				settings.terminalSize = size
			}
			_ = request.Reply(ok, nil)
		case "shell":
			if len(request.Payload) == 0 {
				return t.terminal(ctx, stream, requests, request, settings)
			}
			_ = request.Reply(false, nil)
		default:
			_ = request.Reply(false, nil)
		}
	}
	return nil
}

func validTerminal(term string) bool {
	if term == "" || len(term) > 64 {
		return false
	}
	for _, c := range term {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func (t *terminalTarget) terminal(ctx context.Context, stream ssh.Channel, requests <-chan *ssh.Request, request *ssh.Request, settings terminalSettings) error {
	if !t.telnet {
		if !t.exclusive.TryLock() {
			_ = request.Reply(false, nil)
			return errors.New("serial console is already in use")
		}
		defer t.exclusive.Unlock()
	}
	raw, err := t.open(ctx)
	if err != nil {
		_ = request.Reply(false, nil)
		return err
	}
	closeBackend := sync.OnceFunc(func() { _ = raw.Close() })
	stop := context.AfterFunc(ctx, closeBackend)
	defer stop()
	defer closeBackend()
	back := raw
	var telnet *telnetStream
	if t.telnet {
		telnet = newTelnetStream(back, settings)
		back = telnet
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	go func() {
		defer closeBackend()
		for request := range requests {
			var size terminalSize
			ok := request.Type == "window-change" && ssh.Unmarshal(request.Payload, &size) == nil
			if ok && telnet != nil {
				ok = telnet.resize(size) == nil
			}
			_ = request.Reply(ok, nil)
		}
	}()
	go func() {
		if _, err := io.Copy(back, stream); err != nil {
			closeBackend()
		} else if half, ok := raw.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	_, err = io.Copy(stream, back)
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
	return nil
}
