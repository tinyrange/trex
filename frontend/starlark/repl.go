package starlarkfrontend

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unsafe"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

const (
	starlarkConsoleKey = "trex.runtime.console"
	starlarkREPLActive = "trex.runtime.repl.active"
	// starlarkProgramCancelledKey holds a func() error reporting the
	// program's own cancellation, distinct from a REPL interrupt.
	starlarkProgramCancelledKey = "trex.runtime.program.cancelled"
	maxREPLLineSize             = 1 << 20
	maxREPLCompoundSize         = 8 << 20
)

// starlarkConsole is the portable line-oriented boundary used by the REPL.
// Native terminals, tests, and browser hosts can provide independent backends.
type starlarkConsole interface {
	ReadLine(prompt string) (string, error)
	WriteOutput(text string) error
	WriteError(text string) error
}

type streamStarlarkConsole struct {
	input  *bufio.Reader
	output io.Writer
	errors io.Writer
}

func newStreamStarlarkConsole(input io.Reader, output, errors io.Writer) starlarkConsole {
	return &streamStarlarkConsole{input: bufio.NewReader(input), output: output, errors: errors}
}

func (c *streamStarlarkConsole) ReadLine(prompt string) (string, error) {
	if _, err := io.WriteString(c.output, prompt); err != nil {
		return "", err
	}
	line, err := c.input.ReadString('\n')
	if len(line) > 0 && errors.Is(err, io.EOF) {
		err = nil
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, err
}

func (c *streamStarlarkConsole) WriteOutput(text string) error {
	_, err := io.WriteString(c.output, text)
	return err
}

func (c *streamStarlarkConsole) WriteError(text string) error {
	_, err := io.WriteString(c.errors, text)
	return err
}

func installStarlarkConsole(thread *starlark.Thread, console starlarkConsole) {
	thread.SetLocal(starlarkConsoleKey, console)
}

func consoleForThread(thread *starlark.Thread) (starlarkConsole, error) {
	if thread == nil {
		return nil, fmt.Errorf("console: Starlark runtime is unavailable")
	}
	console, ok := thread.Local(starlarkConsoleKey).(starlarkConsole)
	if !ok || console == nil {
		return nil, fmt.Errorf("console: no line console is installed by this runtime backend")
	}
	return console, nil
}

func replBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("repl", args, kwargs); err != nil {
		return nil, err
	}
	if thread == nil || thread.CallStackDepth() < 2 {
		return nil, fmt.Errorf("repl: must be called from a Starlark function")
	}
	if active, _ := thread.Local(starlarkREPLActive).(bool); active {
		return nil, fmt.Errorf("repl: nested REPL sessions are not supported")
	}
	console, err := consoleForThread(thread)
	if err != nil {
		return nil, fmt.Errorf("repl: %w", err)
	}

	globals, err := replCallerScope(thread)
	if err != nil {
		return nil, err
	}
	previous := thread.Local(starlarkREPLActive)
	thread.SetLocal(starlarkREPLActive, true)
	defer thread.SetLocal(starlarkREPLActive, previous)

	options := *starlarkFileOptions()
	options.LoadBindsGlobally = true
	for {
		if err := executeREPLChunk(&options, thread, globals, console); err != nil {
			if errors.Is(err, io.EOF) {
				return starlark.None, nil
			}
			return nil, fmt.Errorf("repl: %w", err)
		}
	}
}

func replCallerScope(thread *starlark.Thread) (starlark.StringDict, error) {
	frame := thread.DebugFrame(1)
	function, ok := frame.Callable().(*starlark.Function)
	if !ok {
		return nil, fmt.Errorf("repl: caller is %s, want Starlark function", frame.Callable().Name())
	}
	globals := make(starlark.StringDict)
	for name, value := range function.Module().Predeclared() {
		globals[name] = value
	}
	for name, value := range function.Globals() {
		globals[name] = value
	}
	for index := 0; index < function.NumFreeVars(); index++ {
		binding, value := function.FreeVar(index)
		if value != nil {
			globals[binding.Name] = value
		}
	}
	for index := 0; index < frame.NumLocals(); index++ {
		binding, value := frame.Local(index)
		if value = cellValue(value); value != nil {
			globals[binding.Name] = value
		}
	}
	return globals, nil
}

// cellValue returns the current value of a local captured by a nested
// function. DebugFrame.Local exposes such locals as the interpreter's
// unexported cell, whose only field is the bound value.
func cellValue(value starlark.Value) starlark.Value {
	if value == nil || value.Type() != "cell" {
		return value
	}
	cell := reflect.ValueOf(value)
	if cell.Kind() != reflect.Pointer || cell.Elem().Kind() != reflect.Struct || cell.Elem().NumField() != 1 {
		return value
	}
	field := cell.Elem().Field(0)
	bound, ok := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface().(starlark.Value)
	if !ok {
		return value
	}
	return bound
}

func executeREPLChunk(options *syntax.FileOptions, thread *starlark.Thread, globals starlark.StringDict, console starlarkConsole) error {
	first := true
	eof := false
	total := 0
	readline := func() ([]byte, error) {
		prompt := "... "
		if first {
			prompt = ">>> "
			first = false
		}
		line, err := console.ReadLine(prompt)
		if errors.Is(err, io.EOF) {
			eof = true
			return nil, io.EOF
		}
		if err != nil {
			return nil, err
		}
		if len(line) > maxREPLLineSize {
			return nil, fmt.Errorf("input line exceeds %d bytes", maxREPLLineSize)
		}
		total += len(line) + 1
		if total > maxREPLCompoundSize {
			return nil, fmt.Errorf("compound input exceeds %d bytes", maxREPLCompoundSize)
		}
		return append([]byte(line), '\n'), nil
	}

	file, err := options.ParseCompoundStmt("<repl>", readline)
	if err != nil {
		if eof {
			return io.EOF
		}
		return writeREPLError(console, err)
	}
	stop := interruptREPLEvaluation(thread)
	if expression := replSoleExpression(file); expression != nil {
		value, err := starlark.EvalExprOptions(file.Options, thread, expression, globals)
		stop()
		if err != nil {
			return writeREPLError(console, err)
		}
		globals["_"] = value
		if value != starlark.None {
			return console.WriteOutput(value.String() + "\n")
		}
		return nil
	}
	err = starlark.ExecREPLChunk(file, thread, globals)
	stop()
	if err != nil {
		return writeREPLError(console, err)
	}
	return nil
}

// replInterrupts, when set by a host backend, returns a channel that receives
// an interactive interrupt (Ctrl-C) and a function that stops delivery.
var replInterrupts func() (<-chan struct{}, func())

const replInterruptReason = "interrupted"

// interruptREPLEvaluation lets an interactive interrupt abandon the current
// statement while the program and its retained state continue. The returned
// function must be called once evaluation finishes.
func interruptREPLEvaluation(thread *starlark.Thread) func() {
	if replInterrupts == nil {
		return func() {}
	}
	interrupts, release := replInterrupts()
	done := make(chan struct{})
	finished := make(chan bool)
	go func() {
		select {
		case <-interrupts:
			thread.Cancel(replInterruptReason)
			<-done
			finished <- true
		case <-done:
			finished <- false
		}
	}()
	return func() {
		close(done)
		interrupted := <-finished
		release()
		if !interrupted {
			return
		}
		// Only this statement's interrupt is withdrawn. A program-level
		// cancellation that raced with it still stops the program.
		thread.Uncancel()
		if cancelled, ok := thread.Local(starlarkProgramCancelledKey).(func() error); ok {
			if err := cancelled(); err != nil {
				thread.Cancel(err.Error())
			}
		}
	}
}

func replSoleExpression(file *syntax.File) syntax.Expr {
	if len(file.Stmts) == 1 {
		if statement, ok := file.Stmts[0].(*syntax.ExprStmt); ok {
			return statement.X
		}
	}
	return nil
}

func writeREPLError(console starlarkConsole, err error) error {
	message := err.Error()
	if evaluation, ok := err.(*starlark.EvalError); ok {
		message = evaluation.Backtrace()
	}
	if writeErr := console.WriteError(message + "\n"); writeErr != nil {
		return writeErr
	}
	return nil
}
