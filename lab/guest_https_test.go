package lab

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	starcrypto "github.com/tinyrange/trex/script/crypto"
	"github.com/tinyrange/trex/vmm/ethernet"
	vmmstar "github.com/tinyrange/trex/vmm/star"
	"go.starlark.net/starlark"
)

func TestGuestHTTPSUsesVirtualEthernetAndVerifiesIdentity(t *testing.T) {
	switcher := ethernet.NewSwitch()
	guestMAC, browserMAC := hardwareAddress("guest"), hardwareAddress("browser")
	guestIP, browserIP := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	guest := lanTestPeer(t.Context(), t, switcher, guestMAC, browserMAC, guestIP, browserIP)
	listener, err := guest.ListenTCP(8443)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	identity, err := starlark.Call(&starlark.Thread{}, starcrypto.Builtins()["tls_server_identity"],
		starlark.Tuple{starlark.String("guest.test"), starlark.MakeInt64(now - 60), starlark.MakeInt64(now + 60)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	attrs := identity.(starlark.HasAttrs)
	cert, _ := attrs.Attr("certificate_pem")
	key, _ := attrs.Attr("private_key_pem")
	root, _ := attrs.Attr("root_pem")
	pair, err := tls.X509KeyPair([]byte(cert.(starlark.Bytes)), []byte(key.(starlark.Bytes)))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "guest.test:8443" || r.TLS == nil {
				http.Error(w, "invalid guest request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go server.ServeTLS(listener, "", "")
	t.Cleanup(func() { _ = server.Close() })
	for _, host := range []string{"guest.test:8443", "wrong.test:8443"} {
		t.Run(host, func(t *testing.T) {
			settings := dictionary(map[string]starlark.Value{
				"lan": vmmstar.NewSwitchValue(switcher), "peer_ip": starlark.String(browserIP.String()),
				"mac": starlark.String(net.HardwareAddr(guestMAC[:]).String()), "host": starlark.String(host), "ca": root,
			})
			surface, closeWeb, err := guestHTTPS(t.Context(), browserMAC, guestIP.String(), settings)
			if err != nil {
				t.Fatal(err)
			}
			defer closeWeb()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, surface.Web.Scheme+"://"+surface.Web.Host+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := surface.Web.Transport.RoundTrip(req)
			if err != nil {
				var verification *tls.CertificateVerificationError
				if host == "wrong.test:8443" && errors.As(err, &verification) {
					return
				}
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if host != "guest.test:8443" || resp.StatusCode != http.StatusNoContent {
				t.Fatalf("unexpected response from %s: %s", host, resp.Status)
			}
		})
	}
}
