package star

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	"go.starlark.net/starlark"
)

// Endpoint exposes an existing streaming HTTP transport for mounting in a
// Starlark route table. The native handler receives the original request.
type Endpoint struct{ Handler http.Handler }

func (*Endpoint) String() string        { return "<http endpoint>" }
func (*Endpoint) Type() string          { return "http.endpoint" }
func (*Endpoint) Freeze()               {}
func (*Endpoint) Truth() starlark.Bool  { return true }
func (*Endpoint) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable http endpoint") }

// NewRouter mounts endpoints and serializes script handlers that share mutable state.
func NewRouter(routes starlark.Value) (*http.ServeMux, error) {
	return newRouter(routes, &sync.Mutex{})
}

// NewFrozenRouter freezes captured state and gives each route an independent thread and mutex.
func NewFrozenRouter(routes starlark.Value) (*http.ServeMux, error) {
	routes.Freeze()
	return newRouter(routes, nil)
}

func newRouter(routes starlark.Value, shared *sync.Mutex) (mux *http.ServeMux, err error) {
	table, ok := routes.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("routes must be a dictionary")
	}
	mux = http.NewServeMux()
	// ServeMux.Handle panics on malformed or overlapping patterns. They are
	// configuration errors supplied by the script, reported at startup.
	defer func() {
		if recovered := recover(); recovered != nil {
			mux = nil
			err = fmt.Errorf("invalid HTTP route: %v", recovered)
		}
	}()
	for _, entry := range table.Items() {
		pattern, ok := starlark.AsString(entry[0])
		if !ok {
			return nil, fmt.Errorf("route pattern must be a string")
		}
		switch target := entry[1].(type) {
		case *Endpoint:
			mux.Handle(pattern, target.Handler)
		case starlark.Callable:
			thread := &starlark.Thread{Name: pattern}
			mux.Handle(pattern, NewApplicationWithMutex(thread, target, shared))
		default:
			return nil, fmt.Errorf("route %q requires a request function or endpoint", pattern)
		}
	}
	return mux, nil
}

const requestContextKey = "web.request.context"

// RequestContext is the context of the in-flight HTTP request. Built-ins can
// use it to cancel outstanding reads or remote lookups when the client leaves.
func RequestContext(t *starlark.Thread) context.Context {
	if ctx, ok := t.Local(requestContextKey).(context.Context); ok {
		return ctx
	}
	return context.Background()
}
