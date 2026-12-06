package star

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/vmm/ethernet/guestweb"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

const (
	httpsRequestLimit  = 32 << 20
	httpsResponseLimit = 128 << 20
)

func (v *switchValue) Attr(name string) (starlark.Value, error) {
	if name == "https_client" {
		return starlark.NewBuiltin("https_client", v.httpsClient), nil
	}
	return nil, nil
}

func (*switchValue) AttrNames() []string { return []string{"https_client"} }

// httpsClient attaches a user-space TCP/IP peer to the switch and returns a
// client for one guest HTTPS service. Cookies are kept per client.
func (v *switchValue) httpsClient(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var guestIP, guestMAC, host, localIP string
	var ca starlark.Bytes
	localMAC := "02:54:52:00:00:fe"
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "guest_ip", &guestIP, "guest_mac", &guestMAC, "host", &host,
		"ca", &ca, "local_ip", &localIP, "local_mac?", &localMAC); err != nil {
		return nil, err
	}
	guestHW, err := parseMAC(guestMAC)
	if err != nil {
		return nil, fmt.Errorf("%s: guest_mac: %w", b.Name(), err)
	}
	localHW, err := parseMAC(localMAC)
	if err != nil {
		return nil, fmt.Errorf("%s: local_mac: %w", b.Name(), err)
	}
	if guestHW == localHW {
		return nil, fmt.Errorf("%s: local_mac must differ from guest_mac", b.Name())
	}
	guest, err1 := netip.ParseAddr(guestIP)
	local, err2 := netip.ParseAddr(localIP)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%s: guest_ip and local_ip must be IPv4 addresses", b.Name())
	}
	life := context.Background()
	resources, _ := lifecycle.ForThread(thread)
	if resources != nil {
		life = resources.Context()
	}
	transport, stop, err := guestweb.Open(life, v.ConnectEthernet(), guestweb.Config{
		LocalMAC: localHW, GuestMAC: guestHW, Local: local, Guest: guest, Host: host, RootPEM: []byte(ca),
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	jar, _ := cookiejar.New(nil)
	c := &httpsClient{host: host, stop: stop, client: &http.Client{
		Transport: transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if resources != nil {
		remove, err := resources.Add(c)
		if err != nil {
			stop()
			return nil, err
		}
		c.remove = remove
	}
	return c, nil
}

type httpsClient struct {
	host   string
	client *http.Client
	once   sync.Once
	stop   func()
	remove func()
	closed bool
	mu     sync.Mutex
}

func (c *httpsClient) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.stop()
		if c.remove != nil {
			c.remove()
		}
	})
	return nil
}

func (c *httpsClient) String() string      { return "<guest_https_client " + c.host + ">" }
func (*httpsClient) Type() string          { return "guest_https_client" }
func (*httpsClient) Freeze()               {}
func (*httpsClient) Truth() starlark.Bool  { return true }
func (*httpsClient) Hash() (uint32, error) { return 0, errors.New("unhashable guest_https_client") }
func (*httpsClient) AttrNames() []string   { return []string{"close", "request"} }
func (c *httpsClient) Attr(name string) (starlark.Value, error) {
	switch name {
	case "request":
		return starlark.NewBuiltin("request", c.request), nil
	case "close":
		return starlark.NewBuiltin("close", func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
			return starlark.None, c.Close()
		}), nil
	}
	return nil, nil
}

func (c *httpsClient) request(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var method, path string
	var headers *starlark.Dict
	var body starlark.Value = starlark.Bytes("")
	maximum, timeout := 32<<20, 60
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "method", &method, "path", &path, "headers?", &headers,
		"body?", &body, "maximum?", &maximum, "timeout?", &timeout); err != nil {
		return nil, err
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, errors.New("request: client is closed")
	}
	if method == "" || strings.ContainsAny(method, " \t\r\n") || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n#") {
		return nil, errors.New("request: expected an HTTP method and an absolute path")
	}
	if maximum < 1 || maximum > httpsResponseLimit || timeout < 1 || timeout > 3600 {
		return nil, errors.New("request: maximum must be 1..128MiB and timeout 1..3600 seconds")
	}
	var payload []byte
	switch v := body.(type) {
	case starlark.Bytes:
		payload = []byte(v)
	case starlark.String:
		payload = []byte(v)
	default:
		return nil, fmt.Errorf("request: body must be bytes or a string, not %s", body.Type())
	}
	if len(payload) > httpsRequestLimit {
		return nil, errors.New("request: body exceeds 32MiB")
	}
	ctx := context.Background()
	if resources, err := lifecycle.ForThread(thread); err == nil {
		ctx = resources.Context()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.host+path, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	if headers != nil {
		for _, item := range headers.Items() {
			name, ok1 := starlark.AsString(item[0])
			value, ok2 := starlark.AsString(item[1])
			if !ok1 || !ok2 || strings.ContainsAny(name+value, "\r\n") {
				return nil, errors.New("request: headers must map strings to single-line strings")
			}
			if strings.EqualFold(name, "Host") || strings.EqualFold(name, "Content-Length") {
				return nil, fmt.Errorf("request: header %s is set by the client", name)
			}
			req.Header.Set(name, value)
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, fmt.Errorf("request: %s %s timed out", method, path)
		}
		return nil, fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maximum)+1))
	if err != nil {
		return nil, fmt.Errorf("request: reading response: %w", err)
	}
	if len(data) > maximum {
		return nil, fmt.Errorf("request: response exceeds %d bytes", maximum)
	}
	names := make([]string, 0, len(resp.Header))
	for name := range resp.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	fields := starlark.NewDict(len(names))
	for _, name := range names {
		values := make([]starlark.Value, len(resp.Header[name]))
		for i, v := range resp.Header[name] {
			values[i] = starlark.String(v)
		}
		_ = fields.SetKey(starlark.String(strings.ToLower(name)), starlark.NewList(values))
	}
	fields.Freeze()
	return starlarkstruct.FromStringDict(starlarkstruct.Default, starlark.StringDict{
		"status": starlark.MakeInt(resp.StatusCode), "headers": fields, "body": starlark.Bytes(data),
	}), nil
}
