package lab

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"

	"github.com/tinyrange/trex/vmm/ethernet"
	"github.com/tinyrange/trex/vmm/ethernet/guestweb"
	"go.starlark.net/starlark"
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
	mac, macErr := net.ParseMAC(guestMAC)
	guest, guestErr := netip.ParseAddr(address)
	local, localErr := netip.ParseAddr(localIP)
	if macErr != nil || len(mac) != 6 || guestErr != nil || localErr != nil {
		return empty, nil, errors.New("guest HTTPS requires a hostname and port, a guest MAC, and two IPv4 addresses")
	}
	transport, stop, err := guestweb.Open(life, lan.ConnectEthernet(), guestweb.Config{
		LocalMAC: localMAC, GuestMAC: [6]byte(mac), Local: local, Guest: guest, Host: host, RootPEM: []byte(ca),
	})
	if err != nil {
		return empty, nil, err
	}
	return Surface{ID: "web", Name: "Open guest website", Kind: "web", Web: &WebSurface{
		Key: rand.Text(), Scheme: "https", Host: host, Transport: transport,
	}}, stop, nil
}
