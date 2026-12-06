package starlarkfrontend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

const sessionEvaluationKey = "trex.runtime.session.evaluation"

// Session retains one runtime, its globals and the resources it opened across
// evaluations. A host that cannot hand the runtime a line console, such as a
// server answering one request per chunk, uses it in place of repl().
type Session struct {
	requests chan sessionRequest
	cancel   context.CancelFunc
	done     chan struct{}
	err      error
	closing  sync.Once
}

type sessionRequest struct {
	ctx    context.Context
	source string
	output io.Writer
	result chan error
}

// OpenSession starts a runtime that lives until Close or until ctx ends.
// Program.Print, Input and the output streams are unused: each evaluation
// names its own output.
func (p Program) OpenSession(ctx context.Context) (*Session, error) {
	ctx, cancel := context.WithCancel(ctx)
	s := &Session{requests: make(chan sessionRequest), cancel: cancel, done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		defer close(s.done)
		s.err = p.withThread(ctx, func(thread *starlark.Thread, environment starlark.StringDict) error {
			globals := make(starlark.StringDict, len(environment))
			for name, value := range environment {
				globals[name] = value
			}
			close(ready)
			for {
				select {
				case <-ctx.Done():
					return nil
				case request := <-s.requests:
					request.result <- evaluateSessionChunk(ctx, thread, globals, request)
				}
			}
		})
	}()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		cancel()
		return nil, s.err
	}
}

// Eval runs one chunk of statements against the session's globals. Prints go
// to output, as does the value of a final expression, which is also bound to
// "_". Evaluations run one at a time in the order they arrive. Ending ctx
// abandons this chunk and keeps the session and everything it retains.
func (s *Session) Eval(ctx context.Context, source string, output io.Writer) error {
	request := sessionRequest{ctx: ctx, source: source, output: output, result: make(chan error, 1)}
	select {
	case s.requests <- request:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return errors.New("the session is closed")
	}
	select {
	case err := <-request.result:
		return err
	case <-s.done:
		return errors.New("the session closed during evaluation")
	}
}

// Close ends the session and releases the resources its evaluations opened.
func (s *Session) Close() error {
	s.closing.Do(s.cancel)
	<-s.done
	if errors.Is(s.err, context.Canceled) {
		return nil
	}
	return s.err
}

func evaluateSessionChunk(session context.Context, thread *starlark.Thread, globals starlark.StringDict, request sessionRequest) error {
	options := *starlarkFileOptions()
	options.LoadBindsGlobally = true
	file, err := options.Parse("<session>", request.source, 0)
	if err != nil {
		return err
	}
	thread.Print = func(_ *starlark.Thread, line string) { _, _ = io.WriteString(request.output, line+"\n") }
	thread.SetLocal(sessionEvaluationKey, request.ctx)
	finished := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-request.ctx.Done():
			thread.Cancel(replInterruptReason)
		case <-finished:
		}
	}()
	defer func() {
		close(finished)
		<-watched
		thread.SetLocal(sessionEvaluationKey, nil)
		thread.Print = nil
		// Only this chunk's interrupt is withdrawn; a closing session stays cancelled.
		thread.Uncancel()
		if err := session.Err(); err != nil {
			thread.Cancel(err.Error())
		}
	}()
	var last syntax.Expr
	if n := len(file.Stmts); n != 0 {
		if statement, ok := file.Stmts[n-1].(*syntax.ExprStmt); ok {
			last = statement.X
			file.Stmts = file.Stmts[:n-1]
		}
	}
	if len(file.Stmts) != 0 {
		if err := starlark.ExecREPLChunk(file, thread, globals); err != nil {
			return err
		}
	}
	if last == nil {
		return nil
	}
	value, err := starlark.EvalExprOptions(file.Options, thread, last, globals)
	if err != nil {
		return err
	}
	globals["_"] = value
	if value != starlark.None {
		_, err = io.WriteString(request.output, value.String()+"\n")
	}
	return err
}

// EvaluationContext returns the lifetime of the session chunk now running on
// the thread, which ends when its caller abandons it. Outside a session it is
// the program's context. Blocking builtins wait on it; resources that outlive
// the chunk belong to ProgramContext.
func EvaluationContext(t *starlark.Thread) context.Context {
	if ctx, ok := t.Local(sessionEvaluationKey).(context.Context); ok {
		return ctx
	}
	return ProgramContext(t)
}

// ErrorText formats an evaluation error with its Starlark backtrace.
func ErrorText(err error) string {
	var evaluation *starlark.EvalError
	if errors.As(err, &evaluation) {
		return strings.TrimRight(evaluation.Backtrace(), "\n")
	}
	return err.Error()
}

// ReadStatement reads one complete interactive statement, calling readline
// for each further line of a compound statement, and returns its source. A
// syntax error is returned with the lines read so far.
func ReadStatement(readline func() ([]byte, error)) (string, error) {
	var source strings.Builder
	var failed error
	_, err := starlarkFileOptions().ParseCompoundStmt("<repl>", func() ([]byte, error) {
		line, err := readline()
		if err != nil {
			failed = err
			return nil, err
		}
		if source.Len()+len(line) > maxREPLCompoundSize {
			return nil, fmt.Errorf("compound input exceeds %d bytes", maxREPLCompoundSize)
		}
		source.Write(line)
		return line, nil
	})
	// Input that ends, or fails, before any statement began is not a syntax error.
	if failed != nil && strings.TrimSpace(source.String()) == "" {
		return "", failed
	}
	return source.String(), err
}
