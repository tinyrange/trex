# HTTP gateway

`httpproxy` serves a fixed HTTP or HTTPS origin through a loopback listener.
It forwards paths, escaped path segments, query strings, request bodies, and
upstream status codes. Redirects aimed at the upstream or its virtual hostname
point back through the gateway.

```sh
go run ./cmd/httpproxy -listen 127.0.0.1:8080 -upstream http://127.0.0.1:8888 -host legacy.example
```

Use `-host` when the application expects a different HTTP Host header from its
network address. If the listener is published through Tailscale Serve, access
is governed by the tailnet's policy and any authentication on the application.
The HTTP gateway passes through the application's own authorization and cookies.

Go applications can embed [the HTTP handler](../web/httpproxy/proxy.go) and
supply a custom transport or application-specific header and response handling.
For an HTTP service reachable through SSH, use a pinned
[`sshproxy.Upstream`](../network/sshproxy/upstream.go) as the transport's
`DialContext` with a fixed HTTP origin.
