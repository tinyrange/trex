package lab

import (
	"context"
	"crypto/rand"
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
	"go.starlark.net/starlark"
	ccnetwork "j5.nz/cc/network"
)

// guestHTTPS connects a web surface directly to a guest over virtual Ethernet.
func guestHTTPS(life context.Context, localMAC [6]byte, address string, settings starlark.Value) (Surface, func(), error) {
	var empty Surface
	config, ok := settings.(*starlark.Dict)
	if !ok {
		return empty, nil, errors.New("expected an HTTPS settings record")
	}
	lan, ok := value(config, "lan").(interface{ ConnectEthernet() ethernet.Endpoint })
	if !ok {
		return empty, nil, errors.New("guest HTTPS requires a virtual Ethernet switch")
	}
	guestMAC, _ := starlark.AsString(value(config, "mac"))
	localIP, _ := starlark.AsString(value(config, "peer_ip"))
	host, _ := starlark.AsString(value(config, "host"))
	ca, _ := value(config, "ca").(starlark.Bytes)
	serverName, service, _ := net.SplitHostPort(host)
	port, portErr := strconv.ParseUint(service, 10, 16)
	mac, macErr := net.ParseMAC(guestMAC)
	guest, guestErr := netip.ParseAddr(address)
	local, localErr := netip.ParseAddr(localIP)
	if serverName == "" || strings.ContainsAny(serverName, "/@?#\\") || portErr != nil || port == 0 ||
		macErr != nil || len(mac) != 6 || guestErr != nil || localErr != nil {
		return empty, nil, errors.New("guest HTTPS requires a hostname and port, a guest MAC, and two IPv4 addresses")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		return empty, nil, errors.New("guest HTTPS requires a PEM certificate authority")
	}
	peer, err := ccnetwork.NewStaticPeer([6]byte(mac), localMAC, guest, local)
	if err != nil {
		return empty, nil, err
	}
	endpoint := lan.ConnectEthernet()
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
			if target != host {
				return nil, errors.New("address is outside the guest HTTPS surface")
			}
			return peer.DialGuest(ctx, uint16(port))
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableCompression:  true, DisableKeepAlives: true,
		MaxConnsPerHost: 16, MaxResponseHeaderBytes: 64 << 10,
	}
	return Surface{ID: "web", Name: "Open guest website", Kind: "web", Web: &WebSurface{
		Key: rand.Text(), Scheme: "https", Host: host, Transport: transport,
	}}, func() {
		cancel()
		<-done
		transport.CloseIdleConnections()
	}, nil
}
