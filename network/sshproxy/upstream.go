package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
)

// DialConn opens a stream with the address metadata expected by the SSH library.
type DialConn func(context.Context) (net.Conn, error)

// Upstream is a pinned SSH peer reached through a caller-supplied transport.
type Upstream struct {
	open   DialConn
	peer   string
	config *ssh.ClientConfig
}

type SSHOptions struct {
	LegacyRSA bool
	LegacyKEX bool
}

// NewUpstream configures a fixed SSH-2 peer, authenticates it with its pinned key, and
// uses a separate gateway-owned identity for the upstream login.
func NewUpstream(open DialConn, peer, user string, key ssh.Signer, hostKey ssh.PublicKey, options SSHOptions) (*Upstream, error) {
	if open == nil || peer == "" || user == "" || key == nil || hostKey == nil {
		return nil, errors.New("SSH target requires a transport, peer, user, client key, and pinned host key")
	}
	algorithms := ssh.SupportedAlgorithms()
	if options.LegacyKEX {
		algorithms.KeyExchanges = append(algorithms.KeyExchanges, ssh.InsecureKeyExchangeDH14SHA1)
	}
	if options.LegacyRSA {
		algorithms.HostKeys = append(algorithms.HostKeys, ssh.KeyAlgoRSA)
	}
	if signer, ok := key.(ssh.AlgorithmSigner); ok && key.PublicKey().Type() == ssh.KeyAlgoRSA {
		signatures := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		if options.LegacyRSA {
			signatures = append(signatures, ssh.KeyAlgoRSA)
		}
		var err error
		key, err = ssh.NewSignerWithAlgorithms(signer, signatures)
		if err != nil {
			return nil, err
		}
	}
	config := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: algorithms.KeyExchanges, Ciphers: algorithms.Ciphers, MACs: algorithms.MACs,
		},
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.FixedHostKey(hostKey), HostKeyAlgorithms: algorithms.HostKeys,
	}
	return &Upstream{open: open, peer: peer, config: config}, nil
}

func (t *Upstream) connect(parent context.Context) (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(parent, handshakeTimeout)
	defer cancel()
	transport, err := t.open(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial SSH target: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = transport.Close() })
	conn, channels, global, err := ssh.NewClientConn(transport, t.peer, t.config)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("authenticate SSH target: %w", err)
	}
	return ssh.NewClient(conn, channels, global), nil
}

// DialContext opens a stream through the upstream SSH peer for a local
// caller, such as an HTTP transport. Closing the stream closes its SSH
// connection. Inbound gateway clients can only open sessions.
func (t *Upstream) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	client, err := t.connect(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := client.DialContext(ctx, network, address)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return &tunnelConn{Conn: stream, client: client}, nil
}

type tunnelConn struct {
	net.Conn
	client *ssh.Client
}

func (c *tunnelConn) Close() error { return c.client.Close() }

func (t *Upstream) serve(ctx context.Context, front ssh.Channel, requests <-chan *ssh.Request) error {
	client, err := t.connect(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	back, replies, err := client.OpenChannel("session", nil)
	if err != nil {
		return fmt.Errorf("open SSH target session: %w", err)
	}
	defer back.Close()
	go func() {
		defer client.Close()
		relayRequests(requests, back, func(r *ssh.Request) bool {
			switch r.Type {
			case "pty-req", "window-change", "shell", "exec", "signal":
				return true
			case "subsystem":
				var subsystem struct{ Name string }
				return ssh.Unmarshal(r.Payload, &subsystem) == nil && subsystem.Name == "sftp"
			}
			return false
		})
	}()
	go copyHalf(back, front)

	var output sync.WaitGroup
	output.Go(func() { _, _ = io.Copy(front, back) })
	output.Go(func() { _, _ = io.Copy(front.Stderr(), back.Stderr()) })
	relayRequests(replies, front, func(r *ssh.Request) bool {
		return r.Type == "exit-status" || r.Type == "exit-signal"
	})
	output.Wait()
	return front.CloseWrite()
}

func relayRequests(requests <-chan *ssh.Request, destination ssh.Channel, allowed func(*ssh.Request) bool) {
	for request := range requests {
		ok := false
		if allowed(request) {
			accepted, err := destination.SendRequest(request.Type, request.WantReply, request.Payload)
			ok = err == nil && accepted
		}
		if request.WantReply {
			_ = request.Reply(ok, nil)
		}
	}
}

func copyHalf(destination ssh.Channel, source io.Reader) {
	_, _ = io.Copy(destination, source)
	_ = destination.CloseWrite()
}
