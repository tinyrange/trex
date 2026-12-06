package labtools

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	starvalue "github.com/tinyrange/trex/script/value"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

var (
	toolIDPattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	fieldKeyPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	operationIDPattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	extensionPattern   = regexp.MustCompile(`^[a-z0-9]{1,8}$`)
	acceptPattern      = regexp.MustCompile(`^\.[a-z0-9]{1,8}$`)
)

// Load evaluates the declarations and binds each tool to its operation.
//
// Recipe modules declare forms with lab.form and lab.field. The tool and
// field aliases also work in Config.Definitions with an explicit recipe.
// Both functions take keyword arguments only.
//
//	tool(
//	    id = "fold-text",          # ^[a-z][a-z0-9-]{0,39}$, unique
//	    recipe = "alpine",        # recipe ID whose machine menu shows the tool
//	    title = "Fold text",       # 1-80 bytes of printable text
//	    operation = "text.fold",   # a key of Config.Operations
//	    # Or supply run = handler, a Starlark function of the submitted values.
//	    fields = [field(...)],     # 1-MaxFields fields with unique keys
//	    description = "",          # up to 400 bytes
//	    submit = "Run",            # button label, 1-80 bytes
//	    response = "download",     # "download" or "text"
//	    submit_on_select = False,  # single required file with a text response
//	    output_extension = "bin",  # ^[a-z0-9]{1,8}$, a naming hint
//	    max_output_bytes = DefaultOutputBytes,  # 1-MaxOutputBytes
//	)
//
//	field(
//	    key = "source",            # ^[a-z][a-z0-9_]{0,39}$, the input map key
//	    kind = "file",             # "file", "secret", "text", "multiline" or "choice"
//	    label = "",                # defaults to the key
//	    help = "",                 # up to 400 bytes
//	    required = True,
//	    max_bytes = 0,             # 0 selects the default of the kind
//	    accept = [],               # file only: up to 8 of ^\.[a-z0-9]{1,8}$
//	    options = [],              # choice only: 1-MaxOptions distinct values
//	)
//
// Form modules use Trex data libraries and can import embedded and workspace Starlark modules.
// Declaration execution stops after MaxDefinitionSteps steps.
func Load(config Config) (*Set, error) {
	set := &Set{operations: config.Operations, now: config.Now, tokens: make(map[string]grant)}
	if set.now == nil {
		set.now = time.Now
	}
	for id, operation := range config.Operations {
		if !operationIDPattern.MatchString(id) || operation == nil {
			return nil, fmt.Errorf("lab tools: invalid operation %q", id)
		}
	}
	if len(config.Definitions) > MaxDefinitionBytes {
		return nil, fmt.Errorf("lab tools: the definitions exceed %d bytes", MaxDefinitionBytes)
	}
	if strings.TrimSpace(config.Definitions) != "" {
		if err := set.loadModule(Module{Name: "tools.star", Source: config.Definitions}); err != nil {
			return nil, err
		}
	}
	for _, m := range config.Modules {
		start := len(set.tools)
		var err error
		if !operationIDPattern.MatchString(m.Recipe) || len(m.Source) > MaxDefinitionBytes {
			err = fmt.Errorf("invalid form module for recipe %q", m.Recipe)
		} else {
			err = set.loadModule(m)
		}
		if err != nil {
			if m.OnLoadError == nil {
				return nil, err
			}
			clear(set.tools[start:])
			set.tools = set.tools[:start]
			m.OnLoadError(err)
		}
	}
	return set, nil
}

func (set *Set) loadModule(m Module) error {
	declaring := true
	defer func() { declaring = false }()
	program := starfrontend.Program{Files: m.Files}
	predeclared := starlark.StringDict{
		"field": starlark.NewBuiltin("field", declareField),
		"tool": starlark.NewBuiltin("tool", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if !declaring {
				return nil, errors.New("forms must be declared during module initialization")
			}
			tool, err := declareTool(args, kwargs, m.Recipe, m.RunSteps, program)
			if err != nil {
				return nil, err
			}
			if len(set.tools) == MaxTools {
				return nil, fmt.Errorf("more than %d tools", MaxTools)
			}
			if _, taken := set.tool(tool.ID); taken {
				return nil, fmt.Errorf("tool %q is declared twice", tool.ID)
			}
			if tool.handler == nil {
				tool.handler = set.operations[tool.Operation]
			}
			if tool.handler == nil {
				return nil, fmt.Errorf("tool %q names the unregistered operation %q", tool.ID, tool.Operation)
			}
			set.tools = append(set.tools, tool)
			return starlark.None, nil
		}),
	}
	scope := m.Context
	if scope == nil {
		scope = starlark.None
	}
	scope.Freeze()
	predeclared["lab"] = &starlarkstruct.Module{Name: "lab", Members: starlark.StringDict{
		"attempt": starlark.NewBuiltin("attempt", starvalue.Attempt),
		"reject": starlark.NewBuiltin("reject", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var message string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "message", &message); err != nil {
				return nil, err
			}
			return nil, Refuse(message)
		}),
		"context": scope, "recipe": starlark.String(m.Recipe), "form": predeclared["tool"], "field": predeclared["field"],
	}}
	program.Builtins = predeclared
	if err := program.ExecModule(context.Background(), m.Name, m.Source, MaxDefinitionSteps); err != nil {
		return fmt.Errorf("lab tools: %w", err)
	}
	return nil
}

// declaredField is the Starlark value that field() returns to tool().
type declaredField struct{ Field }

func (f *declaredField) String() string        { return "field(" + f.Key + ")" }
func (f *declaredField) Type() string          { return "field" }
func (f *declaredField) Freeze()               {}
func (f *declaredField) Truth() starlark.Bool  { return true }
func (f *declaredField) Hash() (uint32, error) { return 0, errors.New("unhashable type: field") }

func declareField(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) != 0 {
		return nil, errors.New("field accepts keyword arguments only")
	}
	field := Field{Required: true}
	var accept, options *starlark.List
	if err := starlark.UnpackArgs("field", nil, kwargs, "key", &field.Key, "kind", &field.Kind,
		"label?", &field.Label, "help?", &field.Help, "required?", &field.Required, "max_bytes?", &field.MaxBytes,
		"accept?", &accept, "options?", &options, "initial?", &field.Initial, "placeholder?", &field.Placeholder); err != nil {
		return nil, err
	}
	if !fieldKeyPattern.MatchString(field.Key) {
		return nil, fmt.Errorf("invalid field key %q", field.Key)
	}
	fail := func(format string, a ...any) (starlark.Value, error) {
		return nil, fmt.Errorf("field %q: %s", field.Key, fmt.Sprintf(format, a...))
	}
	if field.Label == "" {
		field.Label = field.Key
	}
	if !caption(field.Label, 80) || !prose(field.Help, 400) {
		return fail("invalid label or help")
	}
	limit, fallback := MaxValueBytes, DefaultValueBytes
	switch field.Kind {
	case KindFile:
		limit, fallback = MaxFileBytes, DefaultFileBytes
	case KindMultiline:
		fallback = MaxValueBytes
	case KindSecret, KindText, KindChoice:
	default:
		return fail("unknown kind %q", field.Kind)
	}
	if field.MaxBytes == 0 {
		field.MaxBytes = fallback
	}
	if field.MaxBytes < 1 || field.MaxBytes > limit {
		return fail("max_bytes must be between 1 and %d", limit)
	}
	if field.Placeholder != "" && (field.Kind != KindText && field.Kind != KindMultiline || !prose(field.Placeholder, 400)) {
		return fail("invalid placeholder")
	}
	var err error
	if field.Accept, err = stringList(accept, 8); err != nil || field.Kind != KindFile && len(field.Accept) != 0 {
		return fail("accept takes up to 8 extensions of a file field")
	}
	for _, extension := range field.Accept {
		if !acceptPattern.MatchString(extension) {
			return fail("invalid accept entry %q", extension)
		}
	}
	if field.Options, err = stringList(options, MaxOptions); err != nil || (field.Kind == KindChoice) != (len(field.Options) != 0) {
		return fail("options takes 1 to %d values of a choice field", MaxOptions)
	}
	for i, option := range field.Options {
		if !caption(option, min(80, field.MaxBytes)) || contains(field.Options[:i], option) {
			return fail("invalid or repeated option %q", option)
		}
	}
	if field.Initial != "" {
		switch field.Kind {
		case KindText:
			if !prose(field.Initial, field.MaxBytes) {
				return fail("invalid initial text")
			}
		case KindMultiline:
			if len(field.Initial) > field.MaxBytes || !printableLines(field.Initial) {
				return fail("invalid initial text")
			}
		case KindChoice:
			if !contains(field.Options, field.Initial) {
				return fail("initial must be a declared option")
			}
		default:
			return fail("initial requires a text, multiline or choice field")
		}
	}
	return &declaredField{field}, nil
}

func declareTool(args starlark.Tuple, kwargs []starlark.Tuple, recipe string, runSteps uint64, program starfrontend.Program) (Tool, error) {
	if len(args) != 0 {
		return Tool{}, errors.New("tool accepts keyword arguments only")
	}
	tool := Tool{Recipe: recipe, Submit: "Run", OutputExtension: "bin", MaxOutputBytes: DefaultOutputBytes}
	var fields *starlark.List
	var run *starlark.Function
	if err := starlark.UnpackArgs("tool", nil, kwargs, "id", &tool.ID, "title", &tool.Title, "fields", &fields,
		"recipe?", &tool.Recipe, "operation?", &tool.Operation, "run?", &run, "response?", &tool.Response,
		"description?", &tool.Description, "submit?", &tool.Submit, "submit_on_select?", &tool.SubmitOnSelect,
		"output_extension?", &tool.OutputExtension, "max_output_bytes?", &tool.MaxOutputBytes, "display_text?", &tool.DisplayText); err != nil {
		return Tool{}, err
	}
	if !toolIDPattern.MatchString(tool.ID) {
		return Tool{}, fmt.Errorf("invalid tool id %q", tool.ID)
	}
	fail := func(format string, a ...any) (Tool, error) {
		return Tool{}, fmt.Errorf("tool %q: %s", tool.ID, fmt.Sprintf(format, a...))
	}
	switch tool.Response {
	case "":
		tool.Response = "download"
		if tool.DisplayText {
			tool.Response = "text"
		}
	case "download", "text":
		if tool.DisplayText && tool.Response != "text" {
			return fail("conflicting response modes")
		}
		tool.DisplayText = tool.Response == "text"
	default:
		return fail("response must be text or download")
	}
	switch {
	case recipe != "" && tool.Recipe != recipe:
		return fail("form belongs to recipe %q", recipe)
	case !operationIDPattern.MatchString(tool.Recipe):
		return fail("invalid recipe id %q", tool.Recipe)
	case !caption(tool.Title, 80) || !caption(tool.Submit, 80) || !prose(tool.Description, 400):
		return fail("invalid title, submit or description")
	case run != nil && tool.Operation != "":
		return fail("choose one of run and operation")
	case run == nil && !operationIDPattern.MatchString(tool.Operation):
		return fail("invalid operation id %q", tool.Operation)
	case !extensionPattern.MatchString(tool.OutputExtension):
		return fail("invalid output_extension %q", tool.OutputExtension)
	case tool.MaxOutputBytes < 1 || tool.MaxOutputBytes > MaxOutputBytes:
		return fail("max_output_bytes must be between 1 and %d", MaxOutputBytes)
	case fields.Len() < 1 || fields.Len() > MaxFields:
		return fail("fields takes 1 to %d fields", MaxFields)
	}
	for i := range fields.Len() {
		declared, ok := fields.Index(i).(*declaredField)
		if !ok {
			return fail("fields takes field(...) values")
		}
		if _, taken := tool.Field(declared.Key); taken {
			return fail("field %q is declared twice", declared.Key)
		}
		// A field value may be shared between tools; each tool owns its copy.
		field := declared.Field
		field.Accept = append([]string(nil), field.Accept...)
		field.Options = append([]string(nil), field.Options...)
		tool.Fields = append(tool.Fields, field)
	}
	if tool.InputBytes() > MaxInputBytes {
		return fail("the field limits add up to more than %d bytes", MaxInputBytes)
	}
	if tool.SubmitOnSelect && (tool.Response != "text" || len(tool.Fields) != 1 || tool.Fields[0].Kind != KindFile || !tool.Fields[0].Required) {
		return fail("submit_on_select requires exactly one required file field and a text response")
	}
	if run != nil {
		tool.handler = formHandler(run, tool.Fields, runSteps, program)
	}
	return tool, nil
}

// formHandler invokes the frozen module function with a fresh thread and input dictionary.
func formHandler(run *starlark.Function, fields []Field, steps uint64, program starfrontend.Program) Operation {
	if steps == 0 {
		steps = MaxDefinitionSteps
	}
	return func(ctx context.Context, inputs map[string][]byte) ([]byte, error) {
		values := starlark.NewDict(len(inputs))
		for _, f := range fields {
			raw, ok := inputs[f.Key]
			if !ok {
				continue
			}
			var value starlark.Value = starlark.String(raw)
			if f.Kind == KindFile || f.Kind == KindSecret {
				value = starlark.Bytes(raw)
			}
			if err := values.SetKey(starlark.String(f.Key), value); err != nil {
				return nil, err
			}
		}
		result, err := program.Call(ctx, run, starlark.Tuple{values}, steps)
		if err != nil {
			return nil, err
		}
		switch v := result.(type) {
		case starlark.String:
			return []byte(v), nil
		case starlark.Bytes:
			return []byte(v), nil
		default:
			return nil, Refuse("The form handler must return a string or bytes.")
		}
	}
}

func stringList(list *starlark.List, limit int) ([]string, error) {
	if list == nil {
		return nil, nil
	}
	if list.Len() > limit {
		return nil, errors.New("too many entries")
	}
	var out []string
	for i := range list.Len() {
		text, ok := starlark.AsString(list.Index(i))
		if !ok {
			return nil, errors.New("not a string")
		}
		out = append(out, text)
	}
	return out, nil
}

// caption is a non-empty single line; prose may be empty.
func caption(text string, limit int) bool { return text != "" && prose(text, limit) }

func prose(text string, limit int) bool { return len(text) <= limit && printable(text) }

// RequestContext returns the lifetime of the form invocation for scoped I/O.
func RequestContext(t *starlark.Thread) context.Context {
	return starfrontend.ProgramContext(t)
}
