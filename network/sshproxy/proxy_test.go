package sshproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tinyrange/trex/channel"
	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func listener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func startGateway(t *testing.T, routes map[string]Route) (string, ssh.PublicKey) {
	t.Helper()
	key := signer(t)
	server, err := New(key, routes)
	if err != nil {
		t.Fatal(err)
	}
	l := listener(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("SSH gateway did not shut down")
		}
	})
	return l.Addr().String(), key.PublicKey()
}

func dial(address, user string, auth ssh.Signer, host ssh.PublicKey) (*ssh.Client, error) {
	config := &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(auth)},
		HostKeyCallback: ssh.FixedHostKey(host),
	}
	conn, err := net.DialTimeout("tcp", address, 4*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	sshConn, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, channels, requests), nil
}

func tcpDial(address string) DialConn {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
}

func startOldSSH(t *testing.T, userKey ssh.PublicKey, host ssh.Signer) string {
	t.Helper()
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_6.6.1",
		PublicKeyCallback: func(info ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if info.User() != "root" || !bytes.Equal(key.Marshal(), userKey.Marshal()) {
				return nil, errors.New("wrong upstream identity")
			}
			return nil, nil
		},
	}
	config.AddHostKey(host)
	l := listener(t)
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
				conn, incoming, global, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(global)
				for next := range incoming {
					stream, requests, err := next.Accept()
					if err != nil {
						return
					}
					for req := range requests {
						_ = req.Reply(req.Type == "pty-req" || req.Type == "exec", nil)
						if req.Type == "exec" {
							input, _ := io.ReadAll(stream)
							_, _ = stream.Write([]byte("output " + string(input)))
							_, _ = stream.Stderr().Write([]byte("stderr"))
							_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{33}))
							_ = stream.Close()
							break
						}
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestModernRSAReachesPinnedLegacySSH(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	modern, err := ssh.NewSignerWithAlgorithms(rsaKey.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}
	sha1, err := ssh.NewSignerWithAlgorithms(rsaKey.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	backendKey, backendHost := signer(t), signer(t)
	backend := startOldSSH(t, backendKey.PublicKey(), backendHost)
	target, err := NewUpstream(tcpDial(backend), backend, "root", backendKey, backendHost.PublicKey(), SSHOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wrongPin, err := NewUpstream(tcpDial(backend), backend, "root", backendKey, signer(t).PublicKey(), SSHOptions{})
	if err != nil {
		t.Fatal(err)
	}
	address, host := startGateway(t, map[string]Route{
		"gsa":     {Keys: []ssh.PublicKey{rsaKey.PublicKey()}, Target: target},
		"other":   {Keys: []ssh.PublicKey{backendKey.PublicKey()}, Target: target},
		"bad-pin": {Keys: []ssh.PublicKey{rsaKey.PublicKey()}, Target: wrongPin},
	})
	for _, attempt := range []struct {
		route string
		key   ssh.Signer
	}{{"gsa", sha1}, {"gsa", backendKey}, {"other", modern}, {"unknown", modern}} {
		if c, err := dial(address, attempt.route, attempt.key, host); err == nil {
			_ = c.Close()
			t.Fatalf("unexpected authentication for %q", attempt.route)
		}
	}
	client, err := dial(address, "gsa", modern, host)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("gateway accepted a client-selected TCP destination")
	}
	if l, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		_ = l.Close()
		t.Fatal("gateway accepted reverse forwarding")
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader("stdin"), &stdout, &stderr
	err = session.Run("read-only-command")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 33 || stdout.String() != "output stdin" || stderr.String() != "stderr" {
		t.Fatalf("got stdout=%q stderr=%q exit=%v", &stdout, &stderr, err)
	}

	clientBad, err := dial(address, "bad-pin", modern, host)
	if err != nil {
		t.Fatal(err)
	}
	defer clientBad.Close()
	bad, err := clientBad.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	if err := bad.Run("true"); err == nil {
		t.Fatal("gateway accepted a mismatched upstream host key")
	}
}

func TestLegacyKeyExchangeIsUpstreamOptIn(t *testing.T) {
	key := signer(t)
	host := signer(t)
	backend := "127.0.0.1:2222"
	modern, err := NewUpstream(tcpDial(backend), backend, "root", key, host.PublicKey(), SSHOptions{})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewUpstream(tcpDial(backend), backend, "root", key, host.PublicKey(), SSHOptions{LegacyKEX: true})
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(host, map[string]Route{
		"legacy": {Keys: []ssh.PublicKey{key.PublicKey()}, Target: legacy},
	})
	if err != nil {
		t.Fatal(err)
	}
	algorithm := ssh.InsecureKeyExchangeDH14SHA1
	if slices.Contains(modern.config.KeyExchanges, algorithm) ||
		!slices.Contains(legacy.config.KeyExchanges, algorithm) ||
		slices.Contains(server.config.KeyExchanges, algorithm) {
		t.Fatal("legacy key exchange must be restricted to the opted-in upstream")
	}
}

func TestSerialShellIsExclusive(t *testing.T) {
	key := signer(t)
	peers := make(chan net.Conn, 2)
	target := Serial(func(context.Context) (channel.ByteChannel, error) {
		front, back := net.Pipe()
		_ = back.SetDeadline(time.Now().Add(4 * time.Second))
		peers <- back
		return front, nil
	})
	address, host := startGateway(t, map[string]Route{"console": {Keys: []ssh.PublicKey{key.PublicKey()}, Target: target}})
	client, err := dial(address, "console", key, host)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	shell, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer shell.Close()
	stdin, _ := shell.StdinPipe()
	stdout, _ := shell.StdoutPipe()
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	peer := <-peers
	defer peer.Close()
	second, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.Shell(); err == nil {
		t.Fatal("serial device opened by two sessions")
	}
	// Exercise both directions with raw bytes, including Telnet's IAC value.
	request, response := []byte{0, 255, '\r'}, []byte{255, 0, '\n'}
	done := make(chan error, 1)
	go func() {
		got := make([]byte, len(request))
		_, err := io.ReadFull(peer, got)
		if err == nil && !bytes.Equal(request, got) {
			err = errors.New("serial input changed")
		}
		if err == nil {
			_, err = peer.Write(response)
		}
		_ = peer.Close()
		done <- err
	}()
	if _, err := stdin.Write(request); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(response))
	if _, err := io.ReadFull(stdout, got); err != nil || !bytes.Equal(response, got) {
		t.Fatalf("serial output %v, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := shell.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestTelnetShellThroughGateway(t *testing.T) {
	key := signer(t)
	peer, device := net.Pipe()
	defer peer.Close()
	defer device.Close()
	_ = device.SetDeadline(time.Now().Add(4 * time.Second))
	address, host := startGateway(t, map[string]Route{
		"terminal": {Keys: []ssh.PublicKey{key.PublicKey()}, Target: Telnet(func(context.Context) (channel.ByteChannel, error) {
			return peer, nil
		})},
	})
	client, err := dial(address, "terminal", key, host)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	shell, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer shell.Close()
	stdin, _ := shell.StdinPipe()
	stdout, _ := shell.StdoutPipe()
	if err := shell.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer device.Close()
		_, err := device.Write(append([]byte{iac, will, optionEcho}, "ready\r\n"...))
		if err == nil {
			want := []byte{iac, do, optionEcho, 'x', '\r', '\n'}
			got := make([]byte, len(want))
			_, err = io.ReadFull(device, got)
			if err == nil && !bytes.Equal(got, want) {
				err = errors.New("unexpected Telnet negotiation or terminal input")
			}
		}
		if err == nil {
			_, err = device.Write([]byte("bye\r\n"))
		}
		done <- err
	}()
	banner := make([]byte, len("ready\r\n"))
	if _, err := io.ReadFull(stdout, banner); err != nil || string(banner) != "ready\r\n" {
		t.Fatalf("Telnet banner %q, %v", banner, err)
	}
	if _, err := stdin.Write([]byte("x\r")); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(stdout)
	if err != nil || string(output) != "bye\r\n" {
		t.Fatalf("Telnet output %q, %v", output, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := shell.Wait(); err != nil {
		t.Fatal(err)
	}
}
