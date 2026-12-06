// Package labtools declares owner tools for the Virtual Lab Editor and
// dispatches submissions to a Starlark form handler or a registered Go operation.
// Handlers receive the declared inputs in memory for the duration of one call.
package labtools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"go.starlark.net/starlark"
)

// Limits of the declarations and of one call. A declaration may lower a
// per-field or output limit but never raise it past these.
const (
	// MaxDefinitionBytes bounds the Starlark declaration source.
	MaxDefinitionBytes = 64 << 10
	// MaxDefinitionSteps bounds the Starlark execution of the declarations.
	MaxDefinitionSteps = 200_000
	// MaxTools and MaxFields bound what one declaration source may define.
	MaxTools  = 32
	MaxFields = 16
	// MaxOptions bounds the values of one choice field.
	MaxOptions = 32

	// MaxFileBytes is the largest file field; DefaultFileBytes applies when a
	// declaration gives no max_bytes.
	MaxFileBytes     = 64 << 20
	DefaultFileBytes = 16 << 20
	// MaxValueBytes is the largest text or secret field; DefaultValueBytes
	// applies when a declaration gives no max_bytes.
	MaxValueBytes     = 64 << 10
	DefaultValueBytes = 1 << 10
	// MaxInputBytes bounds the sum of the field limits of one tool.
	MaxInputBytes = 96 << 20
	// MaxOutputBytes is the largest result; DefaultOutputBytes applies when a
	// declaration gives no max_output_bytes.
	MaxOutputBytes     = 64 << 20
	DefaultOutputBytes = 16 << 20

	// TokenLifetime is how long an issued call token can be redeemed. A token
	// names one tool and is spent by its first use, successful or not.
	TokenLifetime = time.Minute
	// MaxTokens bounds the outstanding tokens. Issuing another one revokes
	// the token closest to expiry.
	MaxTokens = 16
	// MaxConcurrent bounds the calls admitted at once.
	MaxConcurrent = 1
	// OperationTimeout bounds one operation.
	OperationTimeout = time.Minute
)

// Field kinds.
const (
	KindFile      = "file"      // bytes of a file the owner selects
	KindSecret    = "secret"    // masked value such as a passphrase; any bytes
	KindText      = "text"      // one line of printable UTF-8
	KindMultiline = "multiline" // printable UTF-8 with tabs and line breaks
	KindChoice    = "choice"    // one of the declared options
)

// Operation computes a result from the inputs of one call, keyed by field
// key. An optional field the owner left empty is absent. An operation must
// work on these bytes only and must not retain them after it returns: the
// caller may clear them.
//
// The owner sees the message of an error made with [Refuse]. Any other error
// is reported as a generic failure.
type Operation func(ctx context.Context, inputs map[string][]byte) ([]byte, error)

// Module binds a Starlark form source to a recipe. Name identifies it in errors.
type Module struct {
	Recipe string
	Name   string
	Source string
	// Files supplies workspace imports. Name is the entry path within this filesystem.
	Files fs.FS
	// OnLoadError receives declaration errors when the host can operate without this module.
	// The default is to fail startup. An invalid module contributes no tools.
	OnLoadError func(error)
	// Context is an optional host-supplied value visible only to this module.
	Context starlark.Value
	// RunSteps overrides the execution budget for a trusted host module.
	RunSteps uint64
}

// Config is the host's registration. The zero Config defines no tools.
type Config struct {
	// Definitions is the Starlark declaration source. See [Load].
	Definitions string
	Modules     []Module
	// Operations maps the operation IDs that declarations may name to their
	// implementations.
	Operations map[string]Operation
	// Now replaces the clock used for token expiry. Nil uses time.Now.
	Now func() time.Time
}

// Field is one typed input of a tool.
type Field struct {
	Key         string   `json:"key"`
	Kind        string   `json:"kind"`
	Label       string   `json:"label"`
	Help        string   `json:"help,omitempty"`
	Required    bool     `json:"required"`
	MaxBytes    int      `json:"maxBytes"`
	Accept      []string `json:"accept,omitempty"`
	Options     []string `json:"options,omitempty"`
	Initial     string   `json:"initial,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
}

// Tool is one declared form.
type Tool struct {
	ID          string  `json:"id"`
	Recipe      string  `json:"recipe"`
	Title       string  `json:"title"`
	Description string  `json:"description,omitempty"`
	Submit      string  `json:"submit"`
	Operation   string  `json:"-"`
	Fields      []Field `json:"fields"`
	// OutputExtension is a hint for naming the result. It has no dot.
	OutputExtension string `json:"outputExtension"`
	MaxOutputBytes  int    `json:"maxOutputBytes"`
	Response        string `json:"response"`
	SubmitOnSelect  bool   `json:"submitOnSelect,omitempty"`
	handler         Operation
	DisplayText     bool `json:"displayText,omitempty"`
}

// Field returns the declared field with the given key.
func (t Tool) Field(key string) (Field, bool) {
	for _, field := range t.Fields {
		if field.Key == key {
			return field, true
		}
	}
	return Field{}, false
}

// InputBytes is the sum of the field limits.
func (t Tool) InputBytes() int {
	total := 0
	for _, field := range t.Fields {
		total += field.MaxBytes
	}
	return total
}

// Kind classifies an [Error] for the transport.
type Kind int

const (
	Invalid  Kind = iota + 1 // the inputs do not satisfy the declaration
	NotFound                 // no such tool
	Denied                   // missing, spent, expired or mismatched token
	Busy                     // MaxConcurrent calls are already admitted
	TooLarge                 // an input or the output is over its limit
	Failed                   // the tool did not produce a result
)

// Error is a failure whose message is safe to show the owner. It never
// carries input bytes.
type Error struct {
	Kind    Kind
	Message string
}

func (e *Error) Error() string { return e.Message }

// Refuse returns an operation error whose message the owner sees, such as a
// report of an unreadable file. The message is reduced to one bounded line.
// A run function does the same with fail("message").
func Refuse(message string) error {
	return &Error{Kind: Failed, Message: cleanMessage(message)}
}

func cleanMessage(message string) string {
	message = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, message)), " ")
	if len(message) > 240 {
		cut := 240
		for cut > 0 && !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut] + "…"
	}
	if message == "" {
		return "The operation failed."
	}
	return message
}

// Token admits one call of one tool until it expires.
type Token struct {
	Value   string
	Expires time.Time
}

type grant struct {
	tool    string
	expires time.Time
}

// Set holds the declared tools and dispatches their calls. A nil Set has no
// tools.
type Set struct {
	tools      []Tool
	operations map[string]Operation
	now        func() time.Time

	mu      sync.Mutex
	tokens  map[string]grant
	running int
}

// Tools returns the declared tools in declaration order.
func (s *Set) Tools() []Tool {
	if s == nil {
		return nil
	}
	return s.tools
}

func (s *Set) tool(id string) (Tool, bool) {
	if s != nil {
		for _, tool := range s.tools {
			if tool.ID == id {
				return tool, true
			}
		}
	}
	return Tool{}, false
}

// Issue returns a token for one call of the tool.
func (s *Set) Issue(toolID string) (Token, error) {
	tool, ok := s.tool(toolID)
	if !ok {
		return Token{}, &Error{NotFound, "Unknown tool."}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Token{}, &Error{Failed, "The lab could not prepare this form."}
	}
	token := Token{Value: hex.EncodeToString(raw[:]), Expires: s.now().Add(TokenLifetime)}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	oldest := ""
	for value, held := range s.tokens {
		if !now.Before(held.expires) {
			delete(s.tokens, value)
		} else if oldest == "" || held.expires.Before(s.tokens[oldest].expires) {
			oldest = value
		}
	}
	if len(s.tokens) >= MaxTokens {
		delete(s.tokens, oldest)
	}
	s.tokens[token.Value] = grant{tool.ID, token.Expires}
	return token, nil
}

// Redeem spends the token and admits one call of the tool. The caller must
// finish the call with Run or Cancel.
func (s *Set) Redeem(toolID, token string) (*Call, error) {
	tool, ok := s.tool(toolID)
	if !ok {
		return nil, &Error{NotFound, "Unknown tool."}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.tokens[token]
	delete(s.tokens, token)
	if !ok || held.tool != tool.ID || !s.now().Before(held.expires) {
		return nil, &Error{Denied, "This form has expired. Submit it again."}
	}
	if s.running >= MaxConcurrent {
		return nil, &Error{Busy, "Another tool is running. Try again when it finishes."}
	}
	s.running++
	return &Call{set: s, tool: tool, operation: tool.handler}, nil
}

// Call is one admitted call.
type Call struct {
	set       *Set
	tool      Tool
	operation Operation
	done      sync.Once
}

// Tool returns the tool being called.
func (c *Call) Tool() Tool { return c.tool }

// Cancel ends the call without running it. It does nothing after Run.
func (c *Call) Cancel() {
	c.done.Do(func() {
		c.set.mu.Lock()
		c.set.running--
		c.set.mu.Unlock()
	})
}

// Run validates the inputs against the declaration, runs the operation and
// ends the call. Every returned error is an [*Error].
func (c *Call) Run(ctx context.Context, inputs map[string][]byte) (output []byte, err error) {
	admitted := false
	c.done.Do(func() { admitted = true })
	if !admitted {
		return nil, &Error{Denied, "This form has expired. Submit it again."}
	}
	defer func() {
		c.set.mu.Lock()
		c.set.running--
		c.set.mu.Unlock()
	}()
	checked, err := c.tool.check(inputs)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	defer func() {
		// A panic value may quote input bytes, so it is dropped.
		if recover() != nil {
			output, err = nil, &Error{Failed, "The operation failed."}
		}
	}()
	output, err = c.operation(ctx, checked)
	var shown *Error
	switch {
	case errors.As(err, &shown) && shown.Kind == Failed:
		return nil, &Error{Failed, cleanMessage(shown.Message)}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, &Error{Failed, "The operation ran out of time."}
	case err != nil || ctx.Err() != nil:
		return nil, &Error{Failed, "The operation failed."}
	case len(output) > c.tool.MaxOutputBytes:
		return nil, &Error{TooLarge, fmt.Sprintf("The result is larger than %d bytes.", c.tool.MaxOutputBytes)}
	case c.tool.DisplayText && !utf8.Valid(output):
		return nil, &Error{Failed, "The form returned invalid UTF-8 text."}
	}
	return output, nil
}

// check returns the inputs an operation may see: declared fields only, each
// within its limit and of its kind. Empty values count as absent.
func (t Tool) check(inputs map[string][]byte) (map[string][]byte, error) {
	for key := range inputs {
		if _, ok := t.Field(key); !ok {
			return nil, &Error{Invalid, "The form has an unknown field."}
		}
	}
	checked := make(map[string][]byte, len(t.Fields))
	for _, field := range t.Fields {
		value := inputs[field.Key]
		switch {
		case len(value) == 0:
			if field.Required {
				return nil, &Error{Invalid, field.Label + " is required."}
			}
			continue
		case len(value) > field.MaxBytes:
			return nil, &Error{TooLarge, fmt.Sprintf("%s is larger than %d bytes.", field.Label, field.MaxBytes)}
		case field.Kind == KindText && !printable(string(value)):
			return nil, &Error{Invalid, field.Label + " must be one line of text."}
		case field.Kind == KindMultiline && !printableLines(string(value)):
			return nil, &Error{Invalid, field.Label + " must contain valid text."}
		case field.Kind == KindChoice && !contains(field.Options, string(value)):
			return nil, &Error{Invalid, field.Label + " is not one of its options."}
		}
		checked[field.Key] = value
	}
	return checked, nil
}

func contains(list []string, value string) bool {
	for _, entry := range list {
		if entry == value {
			return true
		}
	}
	return false
}

func printable(text string) bool      { return validText(text, false) }
func printableLines(text string) bool { return validText(text, true) }

func validText(text string, multiline bool) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if !unicode.IsPrint(r) && !(multiline && (r == '\r' || r == '\n' || r == '\t')) {
			return false
		}
	}
	return true
}
