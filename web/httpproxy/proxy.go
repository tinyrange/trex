// Package httpproxy forwards HTTP requests to a fixed upstream origin.
package httpproxy

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

type Options struct {
	// Host overrides the upstream Host header, for example for a virtual host.
	Host string
	// Transport can supply a caller-owned HTTP transport such as an SSH tunnel.
	Transport http.RoundTripper
	// RewriteHeaders can set application-specific upstream request headers.
	RewriteHeaders func(out http.Header, in *http.Request)
	// ModifyResponse runs after the proxy rewrites upstream redirects.
	ModifyResponse func(*http.Response) error
	ErrorLog       *log.Logger
}

// New proxies the incoming path and query to upstream. An upstream is an
// HTTP(S) origin with no path prefix, credentials, query, or fragment.
// Redirects back to the upstream or its virtual host use the gateway origin.
func New(upstream *url.URL, options Options) (http.Handler, error) {
	if upstream == nil || (upstream.Scheme != "http" && upstream.Scheme != "https") ||
		upstream.Hostname() == "" || !httpguts.ValidHostHeader(upstream.Host) ||
		upstream.User != nil || upstream.Opaque != "" || upstream.OmitHost ||
		(upstream.Path != "" && upstream.Path != "/") || upstream.RawPath != "" ||
		upstream.ForceQuery || upstream.RawQuery != "" || upstream.Fragment != "" {
		return nil, errors.New("upstream must be an HTTP or HTTPS origin")
	}
	host := options.Host
	if host == "" {
		host = upstream.Host
	}
	if !httpguts.ValidHostHeader(host) {
		return nil, errors.New("invalid upstream Host header")
	}
	scheme, address := upstream.Scheme, upstream.Host
	transport := options.Transport
	if transport == nil {
		transport = &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		}
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  options.ErrorLog,
		Rewrite: func(r *httputil.ProxyRequest) {
			in := r.In.URL
			r.Out.URL = &url.URL{
				Scheme: scheme, Host: address,
				Path: in.Path, RawPath: in.RawPath,
				RawQuery: in.RawQuery, ForceQuery: in.ForceQuery,
			}
			r.Out.Host = host
			if options.RewriteHeaders != nil {
				options.RewriteHeaders(r.Out.Header, r.In)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := rewriteRedirect(resp, address, host); err != nil {
				return err
			}
			if options.ModifyResponse != nil {
				return options.ModifyResponse(resp)
			}
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

func rewriteRedirect(resp *http.Response, upstream, host string) error {
	location := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || location == "" {
		return nil
	}
	target, err := url.Parse(location)
	if err != nil || target.Opaque != "" || target.User != nil ||
		(target.Scheme != "" && target.Scheme != "http" && target.Scheme != "https") {
		return errors.New("upstream returned an invalid redirect")
	}
	if !strings.EqualFold(target.Host, host) && !strings.EqualFold(target.Host, upstream) {
		return nil
	}
	target.Scheme, target.Host = "", ""
	if target.Path == "" {
		target.Path = "/"
	}
	// A network-path reference starts with "//". Keep a path with that
	// prefix on the gateway origin by adding a dot segment.
	if strings.HasPrefix(target.EscapedPath(), "//") {
		target.Path = "/." + target.Path
		if target.RawPath != "" {
			target.RawPath = "/." + target.RawPath
		}
	}
	resp.Header.Set("Location", target.String())
	return nil
}
