package labfrontend

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tinyrange/trex/frontend/lab/ui"
	"github.com/tinyrange/trex/lab"
	labtools "github.com/tinyrange/trex/lab/tools"
)

func TestOwnerToolRunsOneFormInMemory(t *testing.T) {
	var seen map[string][]byte
	tools, err := labtools.Load(labtools.Config{
		Definitions: `tool(
    id = "reverse",
    recipe = "test-guest",
    title = "Reverse bytes",
    operation = "bytes.reverse",
    output_extension = "rev",
    fields = [
        field(key = "source", kind = "file", label = "Source", max_bytes = 16),
        field(key = "marker", kind = "secret", required = False, max_bytes = 8),
    ],
)`,
		Operations: map[string]labtools.Operation{"bytes.reverse": func(_ context.Context, inputs map[string][]byte) ([]byte, error) {
			seen = inputs
			source := inputs["source"]
			if string(source) == "refuse" {
				return nil, labtools.Refuse("The source cannot be reversed.")
			}
			out := make([]byte, len(source))
			for i, b := range source {
				out[len(source)-1-i] = b
			}
			return out, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	app := httpApp{tools: tools, localHost: "127.0.0.1:7373", tailnetHost: "lab.test:9444", tailnetUser: "owner"}.handler(ui.Files)
	do := func(method, path, login string, header http.Header, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://lab.test:9444"+path, bytes.NewReader(body))
		r.Header = header.Clone()
		if r.Header == nil {
			r.Header = http.Header{}
		}
		r.Header.Set("Tailscale-User-Login", login)
		r.Header.Set("Origin", "https://lab.test:9444")
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	editor := http.Header{"X-Tinyrangex": {"lab"}}
	token := func() string {
		t.Helper()
		w := do("POST", "/api/tools/reverse/token", "owner", editor, nil)
		var issued struct {
			Token          string
			ExpiresSeconds int
		}
		if err := json.NewDecoder(w.Body).Decode(&issued); err != nil || w.Code != http.StatusOK || issued.Token == "" || issued.ExpiresSeconds != 60 {
			t.Fatalf("no token: %d %+v %v", w.Code, issued, err)
		}
		return issued.Token
	}
	form := func(token string, fields ...string) (http.Header, []byte) {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		for i := 0; i < len(fields); i += 2 {
			part, _ := writer.CreateFormFile(fields[i], "private name.bin")
			_, _ = part.Write([]byte(fields[i+1]))
		}
		writer.Close()
		header := editor.Clone()
		header.Set("Content-Type", writer.FormDataContentType())
		header.Set(toolTokenHeader, token)
		return header, body.Bytes()
	}
	run := func(login, token string, fields ...string) *httptest.ResponseRecorder {
		t.Helper()
		header, body := form(token, fields...)
		return do("POST", "/api/tools/reverse/run", login, header, body)
	}

	list := do("GET", "/api/tools", "owner", nil, nil)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"id":"reverse"`) || !strings.Contains(list.Body.String(), `"recipe":"test-guest"`) ||
		!strings.Contains(list.Body.String(), `"outputExtension":"rev"`) || strings.Contains(list.Body.String(), "bytes.reverse") {
		t.Fatalf("unexpected tool list: %d %s", list.Code, list.Body.String())
	}
	if w := do("GET", "/api/tools", "another member", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("listed tools for another member: %d", w.Code)
	}
	if w := do("POST", "/api/tools/reverse/token", "another member", editor, nil); w.Code != http.StatusForbidden {
		t.Fatalf("issued a token to another member: %d", w.Code)
	}
	if w := do("POST", "/api/tools/reverse/token", "owner", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("issued a token outside the editor: %d", w.Code)
	}
	if w := do("POST", "/api/tools/other/token", "owner", editor, nil); w.Code != http.StatusNotFound {
		t.Fatalf("issued a token for an unknown tool: %d", w.Code)
	}

	spent := token()
	w := run("owner", spent, "source", "abc", "marker", "m")
	if w.Code != http.StatusOK || w.Body.String() != "cba" || w.Header().Get("Content-Type") != "application/octet-stream" ||
		w.Header().Get("Content-Disposition") != "attachment" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected result: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	// The request's inputs are cleared once the response is written.
	if string(seen["source"]) != "\x00\x00\x00" || string(seen["marker"]) != "\x00" {
		t.Fatalf("inputs outlived the request: %q", seen)
	}
	seen = nil
	for name, test := range map[string]struct {
		login, token string
		fields       []string
		status       int
		shown        string
	}{
		"spent token":     {"owner", spent, []string{"source", "abc"}, http.StatusForbidden, "This form has expired. Submit it again."},
		"no token":        {"owner", "", []string{"source", "abc"}, http.StatusForbidden, "This form has expired. Submit it again."},
		"another member":  {"another member", token(), []string{"source", "abc"}, http.StatusForbidden, "This lab is available only to its tailnet owner."},
		"unknown field":   {"owner", token(), []string{"source", "abc", "path", "/etc"}, http.StatusBadRequest, "Invalid tool request."},
		"repeated field":  {"owner", token(), []string{"source", "abc", "source", "def"}, http.StatusBadRequest, "Invalid tool request."},
		"missing field":   {"owner", token(), []string{"marker", "m"}, http.StatusBadRequest, "Source is required."},
		"oversized field": {"owner", token(), []string{"source", strings.Repeat("a", 17)}, http.StatusRequestEntityTooLarge, "Source is larger than 16 bytes."},
		"oversized form":  {"owner", token(), []string{"source", strings.Repeat("a", 16<<10)}, http.StatusRequestEntityTooLarge, "The form is larger than this tool accepts."},
		"refusal":         {"owner", token(), []string{"source", "refuse"}, http.StatusUnprocessableEntity, "The source cannot be reversed."},
	} {
		w := run(test.login, test.token, test.fields...)
		if w.Code != test.status || strings.TrimSpace(w.Body.String()) != test.shown {
			t.Errorf("%s: got %d %q", name, w.Code, w.Body.String())
		}
	}
	header := editor.Clone()
	header.Set(toolTokenHeader, token())
	header.Set("Content-Type", "application/json")
	if w := do("POST", "/api/tools/reverse/run", "owner", header, []byte(`{"source":"abc"}`)); w.Code != http.StatusBadRequest {
		t.Fatalf("accepted a form that is not multipart: %d", w.Code)
	}
	// Failed calls release their place.
	if w := run("owner", token(), "source", "xyz"); w.Code != http.StatusOK || w.Body.String() != "zyx" {
		t.Fatalf("a failed call kept its place: %d %q", w.Code, w.Body.String())
	}

	bare := httpApp{localHost: "127.0.0.1:7373"}.handler(ui.Files)
	r := httptest.NewRequest("GET", "http://127.0.0.1:7373/api/tools", nil)
	empty := httptest.NewRecorder()
	bare.ServeHTTP(empty, r)
	if empty.Code != http.StatusOK || strings.TrimSpace(empty.Body.String()) != `{"tools":[]}` {
		t.Fatalf("a lab without tools must list none: %d %q", empty.Code, empty.Body.String())
	}
}

// Exercise the same catalog, token and multipart requests as a file viewer.
func TestWorkspaceFileViewer(t *testing.T) {
	const source = `load(":format.star", "format_report")

def preview(values):
    return format_report(binary.text(values["document"]))

lab.form(id="preview", title="Open preview", run=preview, response="text", submit_on_select=True,
         fields=[lab.field(key="document", kind="file", label="Document")])`
	const format = `load("@stdlib//windows:command_line.star", "command_line_arguments")

def format_report(text):
    return json.encode([lab.recipe, path.base("/report"), type(clock.unix())] + command_line_arguments(text))
`
	workspace := fstest.MapFS{
		"view/forms.star":  {Data: []byte(source)},
		"view/format.star": {Data: []byte(format)},
	}
	viewers, err := loadForms(workspace, []lab.Recipe{{ID: "test-guest"}}, labtools.Config{}, []string{"test-guest=view/forms.star"})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://127.0.0.1:7373"
	handler := httpApp{tools: viewers, localHost: "127.0.0.1:7373"}.handler(ui.Files)
	request := func(method, path string, body *bytes.Buffer, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, body)
		req.Header.Set("Origin", origin)
		req.Header.Set("X-TinyRangeX", "lab")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
		return rec
	}
	list := request("GET", "/api/tools", new(bytes.Buffer), nil)
	var catalog struct {
		Tools []struct {
			ID, Recipe, Response string
			SubmitOnSelect       bool `json:"submitOnSelect"`
		}
	}
	if err := json.Unmarshal(list.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Tools) != 1 {
		t.Fatal("missing viewer")
	}
	viewer := catalog.Tools[0]
	if viewer.ID != "preview" || viewer.Recipe != "test-guest" || viewer.Response != "text" || !viewer.SubmitOnSelect {
		t.Fatalf("unexpected viewer %+v", viewer)
	}
	path := "/api/tools/" + viewer.ID
	issued := request("POST", path+"/token", new(bytes.Buffer), nil)
	var token struct{ Token string }
	if err := json.Unmarshal(issued.Body.Bytes(), &token); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("document", "blob")
	if err != nil {
		t.Fatal(err)
	}
	const input = `"System status" ready`
	if _, err := part.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	result := request("POST", path+"/run", &body, map[string]string{"Content-Type": form.FormDataContentType(), toolTokenHeader: token.Token})
	if result.Body.String() != `["test-guest","report","int","System status","ready"]` {
		t.Fatalf("unexpected text: %q", result.Body.String())
	}
}
