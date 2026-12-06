package labfrontend

import (
	"context"

	"encoding/hex"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/tinyrange/trex/lab"
	labtools "github.com/tinyrange/trex/lab/tools"
	"github.com/tinyrange/trex/vmm"
)

type httpApp struct {
	ctx                                 context.Context
	manager                             *lab.Manager
	media                               mediaLibrary
	catalog                             []lab.Recipe
	templates                           []lab.Template
	software                            []lab.SoftwareTitle
	alpine                              *lab.AlpineRepository
	guestSite                           *guestSite
	tools                               *labtools.Set
	localHost, tailnetHost, tailnetUser string
}

func (a httpApp) handler(ui fs.FS) http.Handler {
	mux, web, err := a.routes(ui)
	if err != nil {
		panic(err)
	} // The application module is embedded and checked at build time by its HTTP tests.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "http://" + a.localHost
		switch r.Host {
		case a.localHost:
		case a.tailnetHost:
			origin = "https://" + a.tailnetHost
			if a.tailnetHost == "" || a.tailnetUser == "" || r.Header.Get("Tailscale-User-Login") != a.tailnetUser {
				http.Error(w, "This lab is available only to its tailnet owner.", http.StatusForbidden)
				return
			}
		default:
			http.Error(w, "Unknown lab host.", http.StatusForbidden)
			return
		}
		if _, pattern := web.Handler(r); pattern != "" {
			web.ServeHTTP(w, r)
			return
		}
		if given := r.Header.Get("Origin"); given != "" && given != origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "Open the editor from its lab address.", http.StatusForbidden)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("X-TinyRangeX") != "lab" {
			http.Error(w, "Use the lab editor to change this workspace.", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		wsOrigin := "ws://" + r.Host
		if r.Host == a.tailnetHost {
			wsOrigin = "wss://" + r.Host
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; font-src 'self'; connect-src 'self' "+wsOrigin+"; frame-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
		mux.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func decode(w http.ResponseWriter, r *http.Request, value any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid lab request.", http.StatusBadRequest)
		return false
	}
	return true
}

func (a httpApp) definition(fn func(http.ResponseWriter, lab.Definition)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var d lab.Definition
		if !decode(w, r, &d) {
			return
		}
		if err := a.encodePasswords(d); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		fn(w, d)
	}
}

func (a httpApp) encodePasswords(d lab.Definition) error {
	for _, node := range d.Nodes {
		i := slices.IndexFunc(a.catalog, func(recipe lab.Recipe) bool { return recipe.ID == node.Recipe })
		if i < 0 {
			continue
		}
		for _, field := range a.catalog[i].Fields {
			if field.Kind != "password" {
				continue
			}
			input, submitted := node.Config[field.Key].(map[string]any)
			if !submitted {
				continue
			}
			password, ok := input["password"].(string)
			if !ok || len(input) != 1 || field.EncodePassword == nil {
				return errors.New("Invalid entry for " + field.Label + ".")
			}
			credential, err := field.EncodePassword(password)
			if err != nil {
				return err
			}
			node.Config[field.Key] = hex.EncodeToString(credential)
		}
	}
	return nil
}

func (a httpApp) surface(f func(http.ResponseWriter, *http.Request, lab.Surface)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := a.manager.Surface(r.PathValue("id"), r.PathValue("surface"))
		if !ok {
			http.Error(w, "This guest surface is closed.", http.StatusNotFound)
			return
		}
		f(w, r, s)
	}
}

func (a httpApp) frame(w http.ResponseWriter, r *http.Request, s lab.Surface) {
	if s.Display == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	frame, err := s.Display.Capture(ctx)
	if err != nil || frame == nil {
		http.Error(w, "Waiting for the guest display.", http.StatusConflict)
		return
	}
	if pointer, ok := s.Display.(vmm.AbsolutePointerSource); ok {
		if on, _ := pointer.AbsolutePointer(ctx); on {
			w.Header().Set("X-TinyRangeX-Pointer", "absolute")
		}
	}
	w.Header().Set("Content-Type", "image/png")
	if r.URL.Query().Has("save") {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": r.PathValue("id") + ".png"}))
	}
	_ = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(w, frame)
}

func (a httpApp) terminal(w http.ResponseWriter, r *http.Request, s lab.Surface) {
	if s.Terminal == nil {
		http.NotFound(w, r)
		return
	}
	reply(w, map[string]any{"text": s.Terminal.Text(), "waiting": true})
}

func (a httpApp) input(w http.ResponseWriter, r *http.Request, s lab.Surface) {
	var input vmm.Input
	if !decode(w, r, &input) {
		return
	}
	if !validInputSize(input) {
		http.Error(w, "Guest input is too large.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var err error
	switch {
	case s.Display != nil:
		err = s.Display.Input(ctx, input)
	case s.Terminal != nil && input.Kind == "text":
		err = s.Terminal.Input(ctx, input.Text)
	default:
		err = errors.New("this guest does not support that input")
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validInputSize(input vmm.Input) bool {
	return len(input.Text) <= 4096 && len(input.Keys) <= 6 && len(input.Key) <= 24 && len(input.Buttons) <= 3
}

// station forwards one 5250 display station API call to the guest's session.
// The lab has already authorized the editor, so it supplies the session token
// and presents the request as same-origin to the session.
func (a httpApp) station(path string) func(http.ResponseWriter, *http.Request, lab.Surface) {
	return func(w http.ResponseWriter, r *http.Request, s lab.Surface) {
		if s.Station == nil {
			http.NotFound(w, r)
			return
		}
		forward := r.Clone(r.Context())
		forward.URL = &url.URL{Path: path, RawQuery: r.URL.RawQuery}
		forward.Host = "station"
		forward.Header = r.Header.Clone()
		forward.Header.Set("Authorization", "Bearer "+s.Station.Token)
		forward.Header.Set("Origin", "http://station")
		s.Station.ServeHTTP(w, forward)
	}
}
