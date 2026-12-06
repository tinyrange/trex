// Package policy embeds pure Starlark functions in native callers.
// Each call runs on its own thread with its own JSON-compatible input values.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	starvalue "github.com/tinyrange/trex/script/value"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// Module contains frozen functions that can be called concurrently.
type Module struct{ globals starlark.StringDict }

// Compile evaluates source once, with the supplied built-ins.
func Compile(name, source string, bindings starlark.StringDict) (*Module, error) {
	globals, err := starlark.ExecFileOptions(&syntax.FileOptions{}, &starlark.Thread{Name: name}, name, source, bindings)
	if err != nil {
		return nil, err
	}
	return &Module{globals}, nil
}

// Value converts a Go value's JSON representation, respecting field tags and
// preserving the distinction between integral and fractional numbers.
func Value(v any) (starlark.Value, error) {
	if s, ok := v.(starlark.Value); ok {
		return s, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	var generic any
	if err = decoder.Decode(&generic); err != nil {
		return nil, err
	}
	return starvalue.Starlark(generic)
}

// Decode copies a JSON-compatible Starlark value into a Go destination.
func Decode(v starlark.Value, out any) error {
	n, err := starvalue.Native(v)
	if err != nil {
		return err
	}
	data, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// Call invokes a module function. Native inputs are copied into the thread;
// explicit Starlark values may be used to supply scoped native capabilities.
func (m *Module) Call(ctx context.Context, name string, args ...any) (starlark.Value, error) {
	fn, ok := m.globals[name].(starlark.Callable)
	if !ok {
		return nil, fmt.Errorf("missing policy function %q", name)
	}
	t := &starlark.Thread{Name: name}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { t.Cancel("context canceled") })
	defer stop()
	values := make(starlark.Tuple, len(args))
	for i, arg := range args {
		value, err := Value(arg)
		if err != nil {
			return nil, err
		}
		values[i] = value
	}
	return starlark.Call(t, fn, values, nil)
}
