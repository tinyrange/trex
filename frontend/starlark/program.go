package starlarkfrontend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/tinyrange/trex/storage"
	"go.starlark.net/starlark"
)

// Program runs trusted application policy from a closed, caller-owned filesystem.
// Modules never fall back to the working directory. Native builtins retain their
// normal authority; this API is embedding, not a sandbox for untrusted scripts.
type Program struct {
	// AllowInternet explicitly grants VM gateway creation; disabled by default.
	AllowInternet bool
	Files         fs.FS
	Entry         string
	Args          []string
	Builtins      starlark.StringDict
	Print         func(string)
	// Result consumes the return value of main before program-owned resources close.
	Result       func(starlark.Value) error
	DerivedCache storage.DerivedCache
	// Optional scoped repl() console. The caller owns the streams and must unblock
	// Input on cancellation; nil Input leaves interactive evaluation unavailable.
	Input               io.Reader
	Output, ErrorOutput io.Writer
}

// ExecModule evaluates a declaration and its imports with the normal program
// environment. Resources opened during declaration belong to this evaluation.
func (p Program) ExecModule(ctx context.Context, name, source string, steps uint64) error {
	return p.withThread(ctx, func(thread *starlark.Thread, env starlark.StringDict) error {
		if steps != 0 {
			thread.SetMaxExecutionSteps(thread.ExecutionSteps() + steps)
		}
		_, err := starlark.ExecFileOptions(starlarkFileOptions(), thread, workspaceLabel(name), source, env)
		return err
	})
}

// Call invokes an exported function with a fresh runtime and resource lifetime.
func (p Program) Call(ctx context.Context, fn starlark.Callable, args starlark.Tuple, steps uint64) (starlark.Value, error) {
	var result starlark.Value
	err := p.withThread(ctx, func(thread *starlark.Thread, _ starlark.StringDict) error {
		if steps != 0 {
			thread.SetMaxExecutionSteps(thread.ExecutionSteps() + steps)
		}
		var err error
		result, err = starlark.Call(thread, fn, args, nil)
		return err
	})
	return result, err
}

// RunProgram owns all resources created by the program until main returns.
// Cancellation interrupts Starlark evaluation; native operations retain their
// own cancellation/timeout contracts. Callers must wait for cleanup to complete.
func RunProgram(ctx context.Context, p Program) (err error) {
	if p.Files == nil {
		return fmt.Errorf("program filesystem is nil")
	}
	return p.withThread(ctx, func(thread *starlark.Thread, _ starlark.StringDict) error {
		globals, err := thread.Load(thread, "//"+p.Entry)
		if err != nil {
			return err
		}
		main, ok := globals["main"]
		if !ok {
			return fmt.Errorf("program has no main")
		}
		args := make(starlark.Tuple, len(p.Args))
		for i, s := range p.Args {
			args[i] = starlark.String(s)
		}
		result, err := starlark.Call(thread, main, starlark.Tuple{args}, nil)
		if err == nil && p.Result != nil {
			return p.Result(result)
		}
		return err
	})
}

func (p Program) withThread(ctx context.Context, execute func(*starlark.Thread, starlark.StringDict) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	environment := predeclared()
	for name, value := range p.Builtins {
		if _, exists := environment[name]; exists {
			return fmt.Errorf("program builtin %q shadows runtime", name)
		}
		environment[name] = value
	}
	loader := newModuleLoaderFS(p.Files, environment)
	thread := &starlark.Thread{Name: "application", Load: loader.Load}
	thread.SetLocal(moduleLoaderKey, loader)
	thread.SetLocal(starlarkProgramCancelledKey, ctx.Err)
	thread.SetLocal(programContextKey, ctx)
	resources := installRuntimeResources(thread)
	resources.Derived = p.DerivedCache
	installInternet(thread, p.AllowInternet)
	defer func() {
		var eval *starlark.EvalError
		if ctx.Err() != nil && errors.As(err, &eval) && strings.HasPrefix(eval.Msg, "Starlark computation cancelled:") {
			err = ctx.Err()
		}
		err = errors.Join(err, resources.Close())
	}()
	if p.Input != nil {
		out, errOut := p.Output, p.ErrorOutput
		if out == nil {
			out = io.Discard
		}
		if errOut == nil {
			errOut = io.Discard
		}
		installStarlarkConsole(thread, newStreamStarlarkConsole(programInput{ctx, p.Input}, out, errOut))
	}
	installRuntimeClock(thread)
	thread.Print = func(_ *starlark.Thread, s string) {
		if p.Print != nil {
			p.Print(s)
		}
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			thread.Cancel(ctx.Err().Error())
			resources.Cancel()
		case <-finished:
		}
	}()
	if err = installPredeclaredModules(thread, loader, environment); err != nil {
		return err
	}
	thread.SetLocal(starlarkEnvironmentKey, environment)
	return execute(thread, environment)
}

// The owner unblocks a native read on cancellation. Treat that canceled read as
// EOF so the console exits instead of replacing cancellation with a closed-file
// error; ordinary input failures still propagate.
type programInput struct {
	ctx   context.Context
	input io.Reader
}

func (r programInput) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, io.EOF
	}
	n, err := r.input.Read(p)
	if r.ctx.Err() != nil {
		return 0, io.EOF
	}
	return n, err
}

// ProgramContext returns the context for the current program invocation.
func ProgramContext(t *starlark.Thread) context.Context {
	if ctx, ok := t.Local(programContextKey).(context.Context); ok {
		return ctx
	}
	return context.Background()
}

const programContextKey = "trex.runtime.program.context"
