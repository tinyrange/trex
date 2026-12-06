// Package guestweb reaches one HTTPS service of a guest over a private
// Ethernet switch through a user-space TCP/IP peer. No host socket is used.
package guestweb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tinyrange/trex/vmm/ethernet"
	ccnetwork "j5.nz/cc/network"
)

// Config identifies both ends of the virtual link and the guest service.
type Config struct {
	LocalMAC, GuestMAC [6]byte
	Local, Guest       netip.Addr
	// Host is the TLS server name and port, such as "ent1:8443".
	Host string
	// RootPEM holds the certificate authorities trusted for Host.
	RootPEM []byte
}

// Open connects a peer to the switch endpoint and returns a transport that
// dials only Host. The returned function stops the peer and closes endpoint.
func Open(life context.Context, endpoint ethernet.Endpoint, config Config) (*http.Transport, func(), error) {
	serverName, service, _ := net.SplitHostPort(config.Host)
	port, err := strconv.ParseUint(service, 10, 16)
	if serverName == "" || strings.ContainsAny(serverName, "/@?#\\") || err != nil || port == 0 ||
		!config.Guest.Is4() || !config.Local.Is4() {
		endpoint.Close()
		return nil, nil, errors.New("guest HTTPS requires a hostname and port, a guest MAC, and two IPv4 addresses")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(config.RootPEM) {
		endpoint.Close()
		return nil, nil, errors.New("guest HTTPS requires a PEM certificate authority")
	}
	peer, err := ccnetwork.NewStaticPeer(config.GuestMAC, config.LocalMAC, config.Guest, config.Local)
	if err != nil {
		endpoint.Close()
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(life)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer endpoint.Close()
		defer peer.Close()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			for range 64 {
				frame := endpoint.Receive()
				if frame == nil {
					break
				}
				_ = peer.Receive(frame)
			}
			for range 64 {
				frame := peer.Poll()
				if frame == nil {
					break
				}
				_ = endpoint.Send(frame)
			}
		}
	}()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
			if target != config.Host {
				return nil, errors.New("address is outside the guest HTTPS surface")
			}
			return peer.DialGuest(ctx, uint16(port))
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableCompression:  true, DisableKeepAlives: true,
		MaxConnsPerHost: 16, MaxResponseHeaderBytes: 64 << 10,
	}
	return transport, func() {
		cancel()
		<-done
		transport.CloseIdleConnections()
	}, nil
}
