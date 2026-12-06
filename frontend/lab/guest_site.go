package labfrontend

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tinyrange/trex/lab"
)

type guestSiteLink struct {
	Node    string `json:"node"`
	Surface string `json:"surface"`
	URL     string `json:"url"`
}

type guestSite struct {
	manager             *lab.Manager
	node, surface       string
	local, remote, user string

	mu       sync.Mutex
	runtime  string
	sessions map[string]guestSiteSession
}

type guestSiteSession struct {
	jar  *cookiejar.Jar
	seen time.Time
}

func openGuestSite(manager *lab.Manager, target, listen, origin, editorHost, owner string) (*guestSite, net.Listener, error) {
	if target == "" && origin == "" {
		return nil, nil, nil
	}
	node, surface, ok := strings.Cut(target, "/")
	if !ok || node == "" || surface == "" || strings.Contains(surface, "/") {
		return nil, nil, errors.New("guest-web requires a node/surface pair")
	}
	remote := ""
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Host == editorHost || u.String() != "https://"+u.Host || owner == "" || editorHost == "" {
			return nil, nil, errors.New("guest-web-origin requires a separate bare HTTPS origin and a tailnet owner")
		}
		remote = u.Host
	}
	if host, _, err := net.SplitHostPort(listen); err != nil || !net.ParseIP(host).IsLoopback() {
		return nil, nil, errors.New("guest-web-listen requires a numeric loopback address")
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, nil, err
	}
	return &guestSite{manager: manager, node: node, surface: surface, local: listener.Addr().String(), remote: remote, user: owner}, listener, nil
}

func (g *guestSite) link(remote bool) *guestSiteLink {
	origin := "http://" + g.local
	if remote {
		if g.remote == "" {
			return nil
		}
		origin = "https://" + g.remote
	}
	return &guestSiteLink{Node: g.node, Surface: g.surface, URL: origin + "/"}
}

func (g *guestSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	remote := g.remote != "" && r.Host == g.remote
	if (r.Host != g.local && !remote) || (remote && r.Header.Get("Tailscale-User-Login") != g.user) {
		http.Error(w, "This guest site is available only to its lab owner.", http.StatusForbidden)
		return
	}
	origin := strings.TrimSuffix(g.link(remote).URL, "/")
	source := r.Header.Get("Origin")
	if (source != "" && source != origin) || (r.Method != http.MethodGet && r.Method != http.MethodHead && source != origin) {
		http.Error(w, "Open the guest site directly from the lab.", http.StatusForbidden)
		return
	}
	surface, ok := g.manager.Surface(g.node, g.surface)
	if !ok || !usableWebSurface(surface.Web) {
		http.Error(w, "The guest website is not running.", http.StatusServiceUnavailable)
		return
	}
	if !lab.WebAllowsMethod(r.Method) {
		w.Header().Set("Allow", lab.WebMethods)
		http.Error(w, "Unsupported website method.", http.StatusMethodNotAllowed)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	}
	jar := g.session(w, r, surface.Web.Key, remote)
	target := *r.URL
	target.Scheme, target.Host = webScheme(surface.Web), surface.Web.Host
	upstream := target.Scheme + "://" + target.Host
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	// Same-origin forms must keep their Origin header for the check above.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self' data: blob:; connect-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; frame-ancestors 'self'; form-action 'self'; base-uri 'self'")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	proxy := httputil.ReverseProxy{
		Transport: surface.Web.Transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL, p.Out.Host = &target, target.Host
			p.Out.Header = copyWebHeaders(p.Out.Header, []string{"Accept", "Accept-Language", "Content-Type", "Range", "X-GWT-Permutation"})
			p.Out.Header.Set("Accept-Encoding", "identity")
			if source == origin {
				p.Out.Header.Set("Origin", upstream)
			}
			if base, ok := strings.CutPrefix(r.Header.Get("X-Gwt-Module-Base"), origin+"/"); ok {
				p.Out.Header.Set("X-Gwt-Module-Base", upstream+"/"+base)
			}
			for _, cookie := range jar.Cookies(&target) {
				p.Out.AddCookie(cookie)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			jar.SetCookies(&target, resp.Cookies())
			resp.Header = copyWebHeaders(resp.Header, []string{"Content-Type", "Content-Encoding", "Content-Length", "Content-Disposition", "Accept-Ranges", "Content-Range", "Location"})
			if location := resp.Header.Get("Location"); location != "" {
				local, ok := localWebURL(&target, "/", location)
				if !ok {
					return errors.New("guest redirected outside the website")
				}
				resp.Header.Set("Location", local)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "The guest website is unavailable.", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (g *guestSite) session(w http.ResponseWriter, r *http.Request, runtime string, secure bool) *cookiejar.Jar {
	const name = "tinyrangex-guest-session"
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.runtime != runtime {
		g.runtime = runtime
		g.sessions = make(map[string]guestSiteSession)
	}
	now := time.Now()
	if cookie, err := r.Cookie(name); err == nil {
		if session, ok := g.sessions[cookie.Value]; ok {
			session.seen = now
			g.sessions[cookie.Value] = session
			return session.jar
		}
	}
	if len(g.sessions) >= 64 {
		var oldestID string
		oldest := now
		for id, session := range g.sessions {
			if oldestID == "" || session.seen.Before(oldest) {
				oldestID, oldest = id, session.seen
			}
		}
		delete(g.sessions, oldestID)
	}
	id := rand.Text()
	jar, _ := cookiejar.New(nil)
	g.sessions[id] = guestSiteSession{jar: jar, seen: now}
	http.SetCookie(w, &http.Cookie{Name: name, Value: id, Path: "/", Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return jar
}
