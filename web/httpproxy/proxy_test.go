package httpproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProxyPreservesRequestTarget(t *testing.T) {
	const path = "//legacy/item%2fpart"
	const query = "term=blue+red&term=white&flags=a;b"
	requests := make(chan string, 2)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.RequestURI
		if r.Host != "legacy.example" || r.Header.Get("X-Forwarded-Host") != "" {
			t.Errorf("upstream Host = %q, forwarding header = %q", r.Host, r.Header.Get("X-Forwarded-Host"))
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "form body" || r.Header.Get("X-Lab") != "1" {
				t.Errorf("upstream body = %q, read error = %v, lab header = %q", body, err, r.Header.Get("X-Lab"))
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "legacy response")
	}))
	defer backend.Close()

	origin, _ := url.Parse(backend.URL)
	handler, err := New(origin, Options{
		Host: "legacy.example",
		RewriteHeaders: func(out http.Header, in *http.Request) {
			out.Set("X-Lab", in.Header.Get("X-Selected-Lab"))
		},
		ModifyResponse: func(response *http.Response) error {
			response.Header.Set("X-Lab-Response", "1")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"?" + query, "?"} {
		in := httptest.NewRequest(http.MethodPost, "http://unrelated.invalid"+path+suffix, strings.NewReader("form body"))
		in.Header.Set("X-Forwarded-Host", "unrelated.invalid")
		in.Header.Set("X-Selected-Lab", "1")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, in)
		if out.Code != http.StatusNotFound || out.Body.String() != "legacy response" || out.Header().Get("X-Lab-Response") != "1" {
			t.Fatalf("response status = %d, body = %q, lab header = %q", out.Code, out.Body.String(), out.Header().Get("X-Lab-Response"))
		}
		if got := <-requests; got != path+suffix {
			t.Errorf("upstream target = %q, want %q", got, path+suffix)
		}
	}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest(http.MethodConnect, "unrelated.invalid:1234", nil))
	if out.Code != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT returned %d", out.Code)
	}
}

func TestProxyRedirects(t *testing.T) {
	const host = "legacy.example"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("location"))
		w.WriteHeader(http.StatusFound)
	}))
	defer backend.Close()
	origin, _ := url.Parse(backend.URL)
	handler, err := New(origin, Options{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, to string
		status   int
	}{
		{backend.URL + "/settings?a=1", "/settings?a=1", http.StatusFound},
		{"https://LEGACY.example//a%2fb?x=1#top", "/.//a%2fb?x=1#top", http.StatusFound},
		{"//legacy.example", "/", http.StatusFound},
		{"../settings", "../settings", http.StatusFound},
		{"https://other.example/settings", "https://other.example/settings", http.StatusFound},
		{"javascript:alert(1)", "", http.StatusBadGateway},
	} {
		t.Run(tc.from, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/redirect?location="+url.QueryEscape(tc.from), nil)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if got := out.Header().Get("Location"); out.Code != tc.status || got != tc.to {
				t.Errorf("got status %d and redirect %q, want %d and %q", out.Code, got, tc.status, tc.to)
			}
		})
	}
}
