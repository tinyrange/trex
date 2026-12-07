// Command sshproxy publishes fixed legacy terminal targets through a modern,
// public-key-authenticated SSH listener on host loopback.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/tinyrange/trex/network/sshproxy"
	"github.com/tinyrange/trex/network/sshproxy/native"
	"golang.org/x/crypto/ssh"
)

type config struct {
	Listen  string                 `json:"listen"`
	HostKey string                 `json:"host_key"`
	Routes  map[string]routeConfig `json:"routes"`
}

type routeConfig struct {
	Type           string `json:"type"`
	Address        string `json:"address"`
	Network        string `json:"network,omitempty"`
	AuthorizedKeys string `json:"authorized_keys"`
	User           string `json:"user,omitempty"`
	Identity       string `json:"identity,omitempty"`
	HostKey        string `json:"host_key,omitempty"`
	LegacyRSA      bool   `json:"legacy_rsa,omitempty"`
	LegacyKEX      bool   `json:"legacy_kex,omitempty"`
}

func main() {
	filename := flag.String("config", "", "JSON configuration file")
	flag.Parse()
	if *filename == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *filename); err != nil {
		slog.Error("SSH gateway", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, filename string) error {
	data, err := readSmall(filename)
	if err != nil {
		return err
	}
	var cfg config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after SSH gateway configuration")
	}
	address, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 {
		return errors.New("listen must be a numeric loopback address with a nonzero port")
	}
	base := filepath.Dir(filename)
	host, err := privateKey(base, cfg.HostKey)
	if err != nil {
		return fmt.Errorf("gateway host key: %w", err)
	}
	routes := make(map[string]sshproxy.Route, len(cfg.Routes))
	for name, route := range cfg.Routes {
		routes[name], err = route.build(base)
		if err != nil {
			return fmt.Errorf("route %q: %w", name, err)
		}
	}
	server, err := sshproxy.New(host, routes)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address.String())
	if err != nil {
		return err
	}
	slog.Info("SSH gateway listening", "address", listener.Addr(), "host_key", ssh.FingerprintSHA256(host.PublicKey()))
	return server.Serve(ctx, listener)
}

func (r routeConfig) build(base string) (sshproxy.Route, error) {
	keys, err := publicKeys(base, r.AuthorizedKeys)
	if err != nil {
		return sshproxy.Route{}, err
	}
	var target sshproxy.Target
	switch r.Type {
	case "ssh":
		if r.Network != "" && r.Network != "tcp" {
			return sshproxy.Route{}, errors.New("SSH requires a TCP address")
		}
		key, err := privateKey(base, r.Identity)
		if err != nil {
			return sshproxy.Route{}, fmt.Errorf("upstream identity: %w", err)
		}
		pinned, err := publicKeys(base, r.HostKey)
		if err != nil {
			return sshproxy.Route{}, fmt.Errorf("upstream host key: %w", err)
		}
		if len(pinned) != 1 {
			return sshproxy.Route{}, errors.New("SSH target requires exactly one pinned host key")
		}
		target, err = sshproxy.NewUpstream(native.Socket("tcp", r.Address), r.Address, r.User, key, pinned[0], sshproxy.SSHOptions{
			LegacyRSA: r.LegacyRSA, LegacyKEX: r.LegacyKEX,
		})
		if err != nil {
			return sshproxy.Route{}, err
		}
	case "serial", "telnet":
		network := r.Network
		if network == "" {
			network = "tcp"
		}
		if network == "unix" && r.Type == "serial" {
			r.Address = pathFrom(base, r.Address)
		} else if network != "tcp" {
			return sshproxy.Route{}, errors.New("terminal target requires TCP or a serial Unix socket")
		}
		if r.Address == "" || r.User != "" || r.Identity != "" || r.HostKey != "" || r.LegacyRSA || r.LegacyKEX {
			return sshproxy.Route{}, errors.New("invalid terminal target configuration")
		}
		dial := native.Stream(network, r.Address)
		if r.Type == "serial" {
			target = sshproxy.Serial(dial)
		} else {
			target = sshproxy.Telnet(dial)
		}
	default:
		return sshproxy.Route{}, fmt.Errorf("unknown target type %q", r.Type)
	}
	return sshproxy.Route{Keys: keys, Target: target}, nil
}

func pathFrom(base, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func readSmall(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if len(data) > limit {
		return nil, errors.New("configuration or key file exceeds 1 MiB")
	}
	return data, err
}

func privateKey(base, path string) (ssh.Signer, error) {
	data, err := readSmall(pathFrom(base, path))
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func publicKeys(base, path string) ([]ssh.PublicKey, error) {
	data, err := readSmall(pathFrom(base, path))
	if err != nil {
		return nil, err
	}
	var keys []ssh.PublicKey
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("key file %s line %d: %w", path, i+1, err)
		}
		if len(options) != 0 {
			return nil, fmt.Errorf("key file %s line %d: authorized_keys options are unsupported", path, i+1)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no keys in %s", path)
	}
	return keys, nil
}
