package labtools

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const foldDefinitions = `
source = field(key = "source", kind = "file", label = "Source", max_bytes = 64, accept = [".txt"])
tool(
    id = "fold-text",
    recipe = "test-guest",
    title = "Fold text",
    operation = "text.fold",
    description = "Changes the letter case of a text file.",
    submit = "Fold",
    output_extension = "txt",
    max_output_bytes = 64,
    fields = [
        source,
        field(key = "case", kind = "choice", label = "Case", options = ["upper", "lower"]),
        field(key = "prefix", kind = "text", required = False, max_bytes = 8),
        field(key = "marker", kind = "secret", required = False, max_bytes = 8),
    ],
)
`

// fold is a benign operation: it changes the case of the source bytes.
func fold(ctx context.Context, inputs map[string][]byte) ([]byte, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("no deadline")
	}
	source := inputs["source"]
	switch {
	case bytes.Equal(source, []byte("refuse")):
		return nil, Refuse("That file\n\x00 is not text.")
	case bytes.Equal(source, []byte("leak")):
		return nil, errors.New("private detail")
	case bytes.Equal(source, []byte("panic")):
		panic("private detail")
	case bytes.Equal(source, []byte("grow")):
		return make([]byte, 65), nil
	}
	out := bytes.ToUpper(source)
	if string(inputs["case"]) == "lower" {
		out = bytes.ToLower(source)
	}
	return append(append([]byte(nil), inputs["prefix"]...), out...), nil
}

func loadFold(t *testing.T, now func() time.Time) *Set {
	t.Helper()
	set, err := Load(Config{Definitions: foldDefinitions, Operations: map[string]Operation{"text.fold": fold}, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func call(t *testing.T, set *Set, inputs map[string][]byte) ([]byte, error) {
	t.Helper()
	token, err := set.Issue("fold-text")
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := set.Redeem("fold-text", token.Value)
	if err != nil {
		t.Fatal(err)
	}
	return admitted.Run(t.Context(), inputs)
}

func kind(err error) Kind {
	var shown *Error
	if errors.As(err, &shown) {
		return shown.Kind
	}
	return 0
}

func TestDeclarationsDescribeTheForm(t *testing.T) {
	tools := loadFold(t, nil).Tools()
	if len(tools) != 1 {
		t.Fatalf("expected one tool: %+v", tools)
	}
	tool := tools[0]
	if tool.ID != "fold-text" || tool.Recipe != "test-guest" || tool.Operation != "text.fold" || tool.Submit != "Fold" || tool.OutputExtension != "txt" ||
		tool.MaxOutputBytes != 64 || len(tool.Fields) != 4 || tool.InputBytes() != 64+DefaultValueBytes+8+8 {
		t.Fatalf("unexpected tool: %+v", tool)
	}
	source, _ := tool.Field("source")
	choice, _ := tool.Field("case")
	prefix, _ := tool.Field("prefix")
	if source.Kind != KindFile || !source.Required || source.MaxBytes != 64 || source.Accept[0] != ".txt" ||
		len(choice.Options) != 2 || prefix.Required || prefix.Label != "prefix" {
		t.Fatalf("unexpected fields: %+v", tool.Fields)
	}
	if empty, err := Load(Config{}); err != nil || len(empty.Tools()) != 0 || len((*Set)(nil).Tools()) != 0 {
		t.Fatalf("a host without tools must load: %v", err)
	}
}

func TestDeclarationsCannotReachBeyondRegisteredOperations(t *testing.T) {
	field := `field(key = "source", kind = "file")`
	tool := func(operation, fields string) string {
		return `tool(id = "one", recipe = "test-guest", title = "One", operation = "` + operation + `", fields = [` + fields + `])`
	}
	for name, source := range map[string]string{
		"unregistered operation":              tool("text.other", field),
		"workspace load without a filesystem": `load("//other.star", "x")` + "\n" + tool("text.fold", field),
		"unbounded execution":                 "def spin():\n    for i in range(1 << 30):\n        pass\nspin()",
		"repeated tool":                       tool("text.fold", field) + "\n" + tool("text.fold", field),
		"repeated field":                      tool("text.fold", field+","+field),
		"no fields":                           tool("text.fold", ""),
		"non-field value":                     tool("text.fold", `"source"`),
		"positional arguments":                `field("source", "file")`,
		"unknown kind":                        tool("text.fold", `field(key = "source", kind = "path")`),
		"path-like key":                       tool("text.fold", `field(key = "../source", kind = "file")`),
		"oversized file":                      tool("text.fold", `field(key = "source", kind = "file", max_bytes = (64 << 20) + 1)`),
		"oversized value":                     tool("text.fold", `field(key = "source", kind = "secret", max_bytes = (64 << 10) + 1)`),
		"oversized tool":                      tool("text.fold", `field(key = "a", kind = "file", max_bytes = 64 << 20), field(key = "b", kind = "file", max_bytes = 64 << 20)`),
		"choice without options":              tool("text.fold", `field(key = "source", kind = "choice")`),
		"options on a file":                   tool("text.fold", `field(key = "source", kind = "file", options = ["a"])`),
		"accept pattern":                      tool("text.fold", `field(key = "source", kind = "file", accept = ["*/*"])`),
		"output extension":                    `tool(id = "one", recipe = "test-guest", title = "One", operation = "text.fold", output_extension = "../x", fields = [` + field + `])`,
		"oversized output":                    `tool(id = "one", recipe = "test-guest", title = "One", operation = "text.fold", max_output_bytes = (64 << 20) + 1, fields = [` + field + `])`,
	} {
		if _, err := Load(Config{Definitions: source, Operations: map[string]Operation{"text.fold": fold}}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := Load(Config{Definitions: strings.Repeat("#", MaxDefinitionBytes+1)}); err == nil {
		t.Error("accepted oversized definitions")
	}
	if _, err := Load(Config{Operations: map[string]Operation{"text.fold": nil}}); err == nil {
		t.Error("accepted a nil operation")
	}
}

func TestCallRunsTheOperationOnValidatedInputs(t *testing.T) {
	set := loadFold(t, nil)
	out, err := call(t, set, map[string][]byte{"source": []byte("Mixed"), "case": []byte("lower"), "prefix": []byte("> "), "marker": {0, 0xff}})
	if err != nil || string(out) != "> mixed" {
		t.Fatalf("unexpected result: %q %v", out, err)
	}
	// An empty optional value is absent rather than an empty entry.
	if out, err := call(t, set, map[string][]byte{"source": []byte("a"), "case": []byte("upper"), "prefix": {}}); err != nil || string(out) != "A" {
		t.Fatalf("unexpected result: %q %v", out, err)
	}
	for name, test := range map[string]struct {
		inputs map[string][]byte
		kind   Kind
		shown  string
	}{
		"missing file":     {map[string][]byte{"case": []byte("upper")}, Invalid, "Source is required."},
		"unknown field":    {map[string][]byte{"source": []byte("a"), "case": []byte("upper"), "path": []byte("/etc")}, Invalid, "The form has an unknown field."},
		"oversized file":   {map[string][]byte{"source": make([]byte, 65), "case": []byte("upper")}, TooLarge, "Source is larger than 64 bytes."},
		"unknown option":   {map[string][]byte{"source": []byte("a"), "case": []byte("title")}, Invalid, "Case is not one of its options."},
		"multiline text":   {map[string][]byte{"source": []byte("a"), "case": []byte("upper"), "prefix": []byte("a\nb")}, Invalid, "prefix must be one line of text."},
		"refusal":          {map[string][]byte{"source": []byte("refuse"), "case": []byte("upper")}, Failed, "That file is not text."},
		"other error":      {map[string][]byte{"source": []byte("leak"), "case": []byte("upper")}, Failed, "The operation failed."},
		"panic":            {map[string][]byte{"source": []byte("panic"), "case": []byte("upper")}, Failed, "The operation failed."},
		"oversized result": {map[string][]byte{"source": []byte("grow"), "case": []byte("upper")}, TooLarge, "The result is larger than 64 bytes."},
	} {
		out, err := call(t, set, test.inputs)
		if out != nil || kind(err) != test.kind || err.Error() != test.shown {
			t.Errorf("%s: got %q %v", name, out, err)
		}
	}
	// Every failed call released its place.
	if out, err := call(t, set, map[string][]byte{"source": []byte("a"), "case": []byte("upper")}); err != nil || string(out) != "A" {
		t.Fatalf("a failed call kept its place: %q %v", out, err)
	}
}

func TestTokensAdmitOneCallOfOneToolForALimitedTime(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	set := loadFold(t, func() time.Time { return now })
	inputs := map[string][]byte{"source": []byte("a"), "case": []byte("upper")}
	denied := func(tool, token string) {
		t.Helper()
		if _, err := set.Redeem(tool, token); kind(err) != Denied {
			t.Fatalf("expected a denied call, got %v", err)
		}
	}
	if _, err := set.Issue("other"); kind(err) != NotFound {
		t.Fatalf("issued a token for an unknown tool: %v", err)
	}
	if _, err := set.Redeem("other", ""); kind(err) != NotFound {
		t.Fatalf("admitted an unknown tool: %v", err)
	}
	denied("fold-text", "")
	denied("fold-text", "0000")

	token, _ := set.Issue("fold-text")
	if token.Expires != now.Add(TokenLifetime) || len(token.Value) != 64 {
		t.Fatalf("unexpected token: %+v", token)
	}
	first, err := set.Redeem("fold-text", token.Value)
	if err != nil {
		t.Fatal(err)
	}
	denied("fold-text", token.Value) // spent

	second, _ := set.Issue("fold-text")
	if _, err := set.Redeem("fold-text", second.Value); kind(err) != Busy {
		t.Fatalf("admitted more than %d calls: %v", MaxConcurrent, err)
	}
	denied("fold-text", second.Value) // a refused call spends its token too
	first.Cancel()
	first.Cancel()
	if _, err := first.Run(t.Context(), inputs); kind(err) != Denied {
		t.Fatalf("a cancelled call ran: %v", err)
	}

	expiring, _ := set.Issue("fold-text")
	now = now.Add(TokenLifetime)
	denied("fold-text", expiring.Value)

	// Issuing past the limit revokes the token closest to expiry.
	earliest, _ := set.Issue("fold-text")
	var latest Token
	for range MaxTokens {
		now = now.Add(time.Millisecond)
		latest, _ = set.Issue("fold-text")
	}
	denied("fold-text", earliest.Value)
	admitted, err := set.Redeem("fold-text", latest.Value)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := admitted.Run(t.Context(), inputs); err != nil || string(out) != "A" {
		t.Fatalf("unexpected result: %q %v", out, err)
	}
}

func TestSubmitOnSelectRequiresSingleFileViewer(t *testing.T) {
	const file = `lab.field(key="document", kind="file")`
	for _, tt := range []struct {
		name, args string
		valid      bool
	}{
		{"viewer", `fields=[` + file + `], response="text"`, true},
		{"missing fields", `response="text"`, false},
		{"download", `fields=[` + file + `], response="download"`, false},
		{"optional", `fields=[lab.field(key="document", kind="file", required=False)], response="text"`, false},
		{"text", `fields=[lab.field(key="document", kind="text")], response="text"`, false},
		{"multiple", `fields=[` + file + `, lab.field(key="note", kind="text", required=False)], response="text"`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			source := "def preview(values):\n    return values[\"document\"]\n" +
				`lab.form(id="preview", title="Preview", run=preview, submit_on_select=True, ` + tt.args + `)`
			set, err := Load(Config{Modules: []Module{{Name: "viewer.star", Recipe: "lab-guest", Source: source}}})
			if !tt.valid {
				if err == nil {
					t.Fatal("accepted invalid form")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tool := set.Tools()[0]
			if tool.Recipe != "lab-guest" || !tool.SubmitOnSelect {
				t.Fatalf("unexpected form: %+v", tool)
			}
			token, err := set.Issue(tool.ID)
			if err != nil {
				t.Fatal(err)
			}
			call, err := set.Redeem(tool.ID, token.Value)
			if err != nil {
				t.Fatal(err)
			}
			out, err := call.Run(t.Context(), map[string][]byte{"document": []byte("A report\n")})
			if err != nil || string(out) != "A report\n" {
				t.Fatalf("preview: %q %v", out, err)
			}
		})
	}
}

func TestOptionalModuleLoadsAtomically(t *testing.T) {
	valid := Module{Name: "valid.star", Recipe: "test-guest", Source: foldDefinitions}
	var loadErr error
	draft := Module{Name: "draft.star", Recipe: valid.Recipe, Source: foldDefinitions + "\nfail('incomplete draft')",
		OnLoadError: func(err error) { loadErr = err }}
	config := Config{Modules: []Module{draft, valid}, Operations: map[string]Operation{"text.fold": fold}}
	set, err := Load(config)
	if err != nil || loadErr == nil || !strings.Contains(loadErr.Error(), "incomplete draft") {
		t.Fatalf("Load: %v, optional module: %v", err, loadErr)
	}
	if got := set.Tools(); len(got) != 1 || got[0].ID != "fold-text" {
		t.Fatalf("unexpected registered forms: %v", got)
	}
	// Correcting the source makes the same optional registration work normally.
	loadErr = nil
	draft.Source = foldDefinitions
	config.Modules = []Module{draft}
	set, err = Load(config)
	if err != nil || loadErr != nil || len(set.Tools()) != 1 {
		t.Fatalf("corrected form failed: %v, %v", err, loadErr)
	}
}
