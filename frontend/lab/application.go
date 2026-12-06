package labfrontend

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"

	"github.com/tinyrange/trex/lab"
	labtools "github.com/tinyrange/trex/lab/tools"
	starjson "github.com/tinyrange/trex/script/json"
	"github.com/tinyrange/trex/script/policy"
	starvalue "github.com/tinyrange/trex/script/value"
	webstar "github.com/tinyrange/trex/web/star"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

//go:embed application.star
var applicationSource string

// operation returns an (ok, value) tuple for application-level error handling.
func operation(data any, err error) (starlark.Value, error) {
	if err != nil {
		return starlark.Tuple{starlark.False, starlark.String(err.Error())}, nil
	}
	val, err := policy.Value(data)
	if err != nil {
		return nil, err
	}
	return starlark.Tuple{starlark.True, val}, nil
}

func strictJSON(body starlark.Bytes, dest any) error {
	decoder := json.NewDecoder(bytes.NewBufferString(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return errors.New("Invalid lab request.")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("Invalid lab request.")
	}
	return nil
}

func (a httpApp) routes(ui fs.FS) (*http.ServeMux, *http.ServeMux, error) {
	host := starlark.StringDict{}
	localSite, remoteSite := (*guestSiteLink)(nil), (*guestSiteLink)(nil)
	if a.guestSite != nil {
		localSite = a.guestSite.link(false)
		remoteSite = a.guestSite.link(true)
	}
	forms := a.tools.Tools()
	if forms == nil {
		forms = []labtools.Tool{}
	}
	for key, native := range map[string]any{"recipes": a.catalog, "templates": a.templates, "software": a.software, "local_site": localSite, "remote_site": remoteSite, "remote_host": a.tailnetHost, "forms": forms} {
		v, err := policy.Value(native)
		if err != nil {
			return nil, nil, err
		}
		host[key] = v
	}
	type fn = func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error)
	bind := func(name string, f fn) { host[name] = starlark.NewBuiltin(name, f) }
	lookup := func(name string, f func(context.Context, string) (any, error)) {
		bind(name, func(t *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
			var value string
			if err := starlark.UnpackArgs(b.Name(), a, k, "value", &value); err != nil {
				return nil, err
			}
			return operation(f(webstar.RequestContext(t), value))
		})
	}
	host["alpine"] = starlark.None
	if a.alpine != nil {
		lookup("alpine", func(ctx context.Context, q string) (any, error) { return a.alpine.Search(ctx, q) })
	}
	lookup("browse", func(_ context.Context, dir string) (any, error) { return a.media.browse(dir) })
	bind("view", func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		return policy.Value(a.manager.View())
	})
	bind("stop", func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		return policy.Value(a.manager.Stop())
	})
	bind("decode_definition", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var body starlark.Bytes
		if err := starlark.UnpackArgs(b.Name(), args, k, "body", &body); err != nil {
			return nil, err
		}
		var d lab.Definition
		err := strictJSON(body, &d)
		return operation(d, err)
	})
	bind("decode_ports", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var body starlark.Bytes
		if err := starlark.UnpackArgs(b.Name(), args, k, "body", &body); err != nil {
			return nil, err
		}
		var d struct {
			Ports []int `json:"ports"`
		}
		err := strictJSON(body, &d)
		return operation(d.Ports, err)
	})
	bind("expose", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var id string
		var value starlark.Value
		if err := starlark.UnpackArgs(b.Name(), args, k, "id", &id, "ports", &value); err != nil {
			return nil, err
		}
		var ports []int
		if err := policy.Decode(value, &ports); err != nil {
			return nil, err
		}
		return operation(a.manager.SetExpose(id, ports))
	})
	def := func(name string, call func(lab.Definition) (any, error)) {
		bind(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
			var val starlark.Value
			if err := starlark.UnpackArgs(b.Name(), args, k, "definition", &val); err != nil {
				return nil, err
			}
			var d lab.Definition
			if err := policy.Decode(val, &d); err != nil {
				return nil, err
			}
			if err := a.encodePasswords(d); err != nil {
				return operation(nil, err)
			}
			return operation(call(d))
		})
	}
	def("save", func(d lab.Definition) (any, error) { return a.manager.Save(d) })
	def("plan", func(d lab.Definition) (any, error) { return a.manager.Plan(d), nil })
	def("apply", func(d lab.Definition) (any, error) { return a.manager.Apply(d) })
	def("run", func(d lab.Definition) (any, error) { return a.manager.Run(d) })
	streams := starlark.StringDict{"assets": &webstar.Endpoint{Handler: http.FileServerFS(ui)}}
	for name, endpoint := range map[string]http.HandlerFunc{
		"form_token": a.issueToolToken, "form_upload": a.runTool, "frame": a.surface(a.frame), "display": a.surface(a.display),
		"terminal": a.surface(a.terminal), "serial": a.surface(a.serial), "input": a.surface(a.input), "screen": a.surface(a.station("/api/screen")),
		"keys": a.surface(a.station("/api/input")), "session": a.surface(a.webSession), "open_guest": a.surface(a.openWeb), "guest": a.surface(a.browseWeb),
	} {
		streams[name] = &webstar.Endpoint{Handler: endpoint}
	}
	bindings := starlark.StringDict{
		"json": &starlarkstruct.Module{Name: "json", Members: starjson.Builtins()},
		"web":  &starlarkstruct.Module{Name: "web", Members: webstar.Builtins()},
		"sha256": starlark.NewBuiltin("sha256", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
			var text string
			if err := starlark.UnpackArgs(b.Name(), a, k, "text", &text); err != nil {
				return nil, err
			}
			sum := sha256.Sum256([]byte(text))
			return starlark.String(hex.EncodeToString(sum[:])), nil
		}),
	}
	app, err := policy.Compile("application.star", applicationSource, bindings)
	if err != nil {
		return nil, nil, err
	}
	tables, err := app.Call(context.Background(), "routes", starvalue.NewRecord(host), starvalue.NewRecord(streams))
	if err != nil {
		return nil, nil, err
	}
	pair, ok := tables.(*starlark.List)
	if !ok || pair.Len() != 2 {
		return nil, nil, errors.New("expected editor and guest routes")
	}
	editor, err := webstar.NewFrozenRouter(pair.Index(0))
	if err != nil {
		return nil, nil, err
	}
	guest, err := webstar.NewFrozenRouter(pair.Index(1))
	return editor, guest, err
}
