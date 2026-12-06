package star_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	starcrypto "github.com/tinyrange/trex/script/crypto"
	"github.com/tinyrange/trex/vmm/ethernet"
	vmmstar "github.com/tinyrange/trex/vmm/star"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
	ccnetwork "j5.nz/cc/network"
)

// guestPeer answers on the switch as the guest's TCP/IP stack.
func guestPeer(t *testing.T, switcher *ethernet.Switch, guest, client [6]byte, guestIP, clientIP netip.Addr) *ccnetwork.Isolated {
	t.Helper()
	peer, err := ccnetwork.NewStaticPeer(client, guest, clientIP, guestIP)
	if err != nil {
		t.Fatal(err)
	}
	port := switcher.Connect()
	life, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-tick.C:
				for frame := port.Receive(); frame != nil; frame = port.Receive() {
					_ = peer.Receive(frame)
				}
				for frame := peer.Poll(); frame != nil; frame = peer.Poll() {
					_ = port.Send(frame)
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = port.Close()
		_ = peer.Close()
	})
	return peer
}

func TestSwitchHTTPSClient(t *testing.T) {
	switcher := ethernet.NewSwitch()
	guestMAC := [6]byte{2, 0, 0, 0, 0, 2}
	guestIP, clientIP := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	guest := guestPeer(t, switcher, guestMAC, [6]byte{2, 0x54, 0x52, 0, 0, 0xfe}, guestIP, clientIP)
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
			switch r.URL.Path {
			case "/login":
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "s1", Path: "/"})
				http.Redirect(w, r, "/home", http.StatusFound)
			case "/echo":
				cookie, _ := r.Cookie("session")
				body := make([]byte, r.ContentLength)
				_, _ = r.Body.Read(body)
				w.Header().Add("X-Seen", r.Method+" "+r.Header.Get("Content-Type"))
				w.Write([]byte(r.Host + "|" + cookie.String() + "|" + string(body)))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go server.ServeTLS(listener, "", "")
	t.Cleanup(func() { _ = server.Close() })

	script := `
def main():
    c = lan.https_client("192.0.2.2", "02:00:00:00:00:02", "guest.test:8443", ca, "192.0.2.1")
    login = c.request("GET", "/login")
    if login.status != 302 or login.headers["location"] != ["/home"]:
        fail("redirect followed or missing", login)
    echo = c.request("POST", "/echo", headers = {"Content-Type": "text/plain"}, body = "ping")
    if echo.status != 200 or echo.body != b"guest.test:8443|session=s1|ping" or echo.headers["x-seen"] != ["POST text/plain"]:
        fail("unexpected echo", echo)
    if c.request("GET", "/missing").status != 404:
        fail("expected 404")
    c.close()
    wrong = lan.https_client("192.0.2.2", "02:00:00:00:00:02", "wrong.test:8443", ca, "192.0.2.1")
    return wrong
main_result = main()
`
	thread := &starlark.Thread{Name: "test"}
	globals, err := starlark.ExecFileOptions(syntax.LegacyFileOptions(), thread, "client.star", script,
		starlark.StringDict{"lan": vmmstar.NewSwitchValue(switcher), "ca": root})
	if err != nil {
		t.Fatal(err)
	}
	wrong := globals["main_result"].(starlark.HasAttrs)
	request, _ := wrong.Attr("request")
	_, err = starlark.Call(thread, request, starlark.Tuple{starlark.String("GET"), starlark.String("/echo")}, []starlark.Tuple{{starlark.String("timeout"), starlark.MakeInt(10)}})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected certificate verification failure, got %v", err)
	}
	closeFn, _ := wrong.Attr("close")
	if _, err := starlark.Call(thread, closeFn, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := starlark.Call(thread, request, starlark.Tuple{starlark.String("GET"), starlark.String("/")}, nil); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed client still usable: %v", err)
	}
}
