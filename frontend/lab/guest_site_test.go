package labfrontend

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tinyrange/trex/lab"
)

func TestGuestSiteKeepsTopLevelPageAndIsolatesBrowserSessions(t *testing.T) {
	const origin = "https://lab.test:9447"
	const page = `<html><script>window.top.document.title = "Guest"</script></html>`
	transport := testWebTransport(func(r *http.Request) (*http.Response, error) {
		if r.Host != guestWebHost || r.Header.Get("Tailscale-User-Login") != "" || r.Header.Get("Authorization") != "" {
			return nil, fmt.Errorf("unexpected guest URL or editor headers")
		}
		response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		switch r.URL.Path {
		case "/":
			if r.Header.Get("Cookie") != "" {
				return nil, fmt.Errorf("unexpected cookie on new guest session")
			}
			response.Header.Set("Set-Cookie", "guest=first; Path=/; HttpOnly")
			response.Header.Set("Content-Type", "text/html")
			response.Body = io.NopCloser(strings.NewReader(page))
		case "/action":
			if r.Method != http.MethodPost || r.Header.Get("Origin") != "http://"+guestWebHost {
				return nil, fmt.Errorf("unexpected action origin")
			}
			response.Body = io.NopCloser(strings.NewReader(r.Header.Get("Cookie")))
		case "/redirect":
			response.StatusCode = http.StatusFound
			response.Header.Set("Location", "http://"+guestWebHost+"/action")
		case "/report":
			response.Header.Set("Content-Disposition", `attachment; filename="report.txt"`)
			response.Body = io.NopCloser(strings.NewReader("diagnostic report"))
		}
		return response, nil
	})
	manager := lab.NewManager(t.Context(), lab.Blank(), lab.Catalog(), testWebFactory{transport}, nil, nil)
	t.Cleanup(manager.Shutdown)
	draft := lab.Blank()
	draft.Nodes = []lab.Node{{ID: "one", Name: "One", Recipe: "web-server"}}
	if _, err := manager.Apply(draft); err != nil {
		t.Fatal(err)
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	deadline := time.After(time.Second)
	for manager.View().State != "running" {
		select {
		case <-deadline:
			t.Fatalf("guest did not start: %+v", manager.View())
		case <-tick.C:
		}
	}
	site := &guestSite{manager: manager, node: "one", surface: "web", local: "127.0.0.1:7377", remote: "lab.test:9447", user: "owner"}
	do := func(method, path, owner, source string, session *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, nil)
		r.Header.Set("Tailscale-User-Login", owner)
		r.Header.Set("Authorization", "Bearer local-credentials")
		r.Header.Set("Cookie", "unrelated=private")
		r.Header.Set("Origin", source)
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		site.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/", "other", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("wrong owner got %d", w.Code)
	}
	entry := do("GET", "/", "owner", "", nil)
	cookies := entry.Result().Cookies()
	if entry.Code != http.StatusOK || entry.Body.String() != page || len(cookies) != 1 || cookies[0].Name == "guest" || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("unexpected top-level page: %d %q %v", entry.Code, entry.Body.String(), cookies)
	}
	if policy := entry.Header().Get("Referrer-Policy"); policy != "same-origin" {
		t.Fatalf("guest pages must retain the origin on same-origin form submissions, got %q", policy)
	}
	if w := do("POST", "/action", "owner", origin, cookies[0]); w.Code != http.StatusOK || w.Body.String() != "guest=first" {
		t.Fatalf("login session failed: %d %q", w.Code, w.Body.String())
	}
	if w := do("POST", "/action", "owner", origin, nil); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("browser sessions shared a cookie: %d %q", w.Code, w.Body.String())
	}
	if w := do("POST", "/action", "owner", "https://lab.test:9446", cookies[0]); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin action got %d", w.Code)
	}
	if w := do("GET", "/redirect", "owner", "", cookies[0]); w.Code != http.StatusFound || w.Header().Get("Location") != "/action" {
		t.Fatalf("guest redirect failed: %d %v", w.Code, w.Header())
	}
	if w := do("POST", "/report", "owner", origin, cookies[0]); w.Code != http.StatusOK ||
		w.Header().Get("Content-Disposition") != `attachment; filename="report.txt"` || w.Body.String() != "diagnostic report" {
		t.Fatalf("guest download failed: %d %v", w.Code, w.Header())
	}
}
