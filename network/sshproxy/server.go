// Package sshproxy terminates SSH and serves an explicitly configured target
// for each authenticated login name.
package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const handshakeTimeout = 12 * time.Second

type Target interface {
	serve(context.Context, ssh.Channel, <-chan *ssh.Request) error
}

type Route struct {
	Keys   []ssh.PublicKey
	Target Target
}

type Server struct {
	config *ssh.ServerConfig
	routes map[string]Target
}

func New(hostKey ssh.Signer, routes map[string]Route) (*Server, error) {
	if hostKey == nil || hostKey.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("an Ed25519 gateway host key is required")
	}
	if len(routes) == 0 {
		return nil, errors.New("at least one route is required")
	}
	s := &Server{routes: make(map[string]Target, len(routes))}
	keys := make(map[string]map[string]bool, len(routes))
	for name, route := range routes {
		if name == "" || route.Target == nil || len(route.Keys) == 0 {
			return nil, fmt.Errorf("route %q requires a login name, target, and authorized keys", name)
		}
		s.routes[name] = route.Target
		keys[name] = make(map[string]bool, len(route.Keys))
		for _, key := range route.Keys {
			if key == nil {
				return nil, fmt.Errorf("route %q has a missing public key", name)
			}
			keys[name][string(key.Marshal())] = true
		}
	}
	algorithms := ssh.SupportedAlgorithms()
	s.config = &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: algorithms.KeyExchanges, Ciphers: algorithms.Ciphers, MACs: algorithms.MACs,
		},
		PublicKeyAuthAlgorithms: algorithms.PublicKeyAuths,
		MaxAuthTries:            6,
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !keys[conn.User()][string(key.Marshal())] {
				return nil, errors.New("unauthorized key for this route")
			}
			return nil, nil
		},
	}
	s.config.AddHostKey(hostKey)
	return s, nil
}

// Serve owns listener and closes active connections when ctx ends.
func (s *Server) Serve(parent context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	var clients sync.WaitGroup
	defer func() {
		cancel()
		stop()
		_ = listener.Close()
		clients.Wait()
	}()
	slots := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			clients.Go(func() {
				defer func() { <-slots }()
				s.handle(ctx, conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

func (s *Server) handle(parent context.Context, transport net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = transport.Close() })
	var sessions sync.WaitGroup
	defer func() {
		cancel()
		stop()
		_ = transport.Close()
		sessions.Wait()
	}()
	_ = transport.SetDeadline(time.Now().Add(handshakeTimeout))
	conn, channels, requests, err := ssh.NewServerConn(transport, s.config)
	if err != nil {
		return
	}
	_ = transport.SetDeadline(time.Time{})
	go ssh.DiscardRequests(requests)
	target := s.routes[conn.User()]
	slots := make(chan struct{}, 8)
	for request := range channels {
		if request.ChannelType() != "session" || len(request.ExtraData()) != 0 {
			_ = request.Reject(ssh.Prohibited, "only session channels are available")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = request.Reject(ssh.ResourceShortage, "too many open sessions")
			continue
		}
		stream, requests, err := request.Accept()
		if err != nil {
			<-slots
			continue
		}
		sessions.Go(func() {
			defer func() { <-slots }()
			defer stream.Close()
			if err := target.serve(ctx, stream, requests); err != nil && ctx.Err() == nil {
				_, _ = fmt.Fprintln(stream.Stderr(), "The target session ended with an error.")
				_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
				slog.Warn("SSH gateway target session", "route", conn.User(), "error", err)
			}
		})
	}
}
