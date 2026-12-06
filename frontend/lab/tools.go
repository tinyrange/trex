package labfrontend

import (
	"errors"
	"io"
	"net/http"
	"time"

	labtools "github.com/tinyrange/trex/lab/tools"
)

// toolTokenHeader carries the single-use token of one owner tool call.
const toolTokenHeader = "X-TinyRangeX-Tool-Token"

// toolFraming allows for the multipart boundaries and headers of one field.
const toolFraming = 4 << 10

func (a httpApp) issueToolToken(w http.ResponseWriter, r *http.Request) {
	token, err := a.tools.Issue(r.PathValue("id"))
	if err != nil {
		toolError(w, err)
		return
	}
	reply(w, struct {
		Token          string `json:"token"`
		ExpiresSeconds int    `json:"expiresSeconds"`
	}{token.Value, int(labtools.TokenLifetime / time.Second)})
}

// runTool reads one multipart form into memory, runs the tool's operation on
// it and returns the result as the response body. The inputs are held only
// for this request and are cleared when it ends.
func (a httpApp) runTool(w http.ResponseWriter, r *http.Request) {
	call, err := a.tools.Redeem(r.PathValue("id"), r.Header.Get(toolTokenHeader))
	if err != nil {
		toolError(w, err)
		return
	}
	defer call.Cancel()
	tool := call.Tool()
	inputs := make(map[string][]byte, len(tool.Fields))
	defer func() {
		for _, value := range inputs {
			clear(value)
		}
	}()
	r.Body = http.MaxBytesReader(w, r.Body, int64(tool.InputBytes()+toolFraming*(len(tool.Fields)+1)))
	// MultipartReader streams the parts. ParseMultipartForm is unsuitable
	// here because it moves large parts into temporary files.
	form, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "Invalid tool request.", http.StatusBadRequest)
		return
	}
	for {
		part, err := form.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			toolReadError(w, err)
			return
		}
		field, declared := tool.Field(part.FormName())
		if _, repeated := inputs[field.Key]; !declared || repeated {
			http.Error(w, "Invalid tool request.", http.StatusBadRequest)
			return
		}
		value, err := io.ReadAll(io.LimitReader(part, int64(field.MaxBytes)+1))
		inputs[field.Key] = value
		if err != nil {
			toolReadError(w, err)
			return
		}
	}
	output, err := call.Run(r.Context(), inputs)
	if err != nil {
		toolError(w, err)
		return
	}
	// The browser names the download; no input-derived name is echoed.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	_, _ = w.Write(output)
}

func toolReadError(w http.ResponseWriter, err error) {
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		http.Error(w, "The form is larger than this tool accepts.", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "Invalid tool request.", http.StatusBadRequest)
}

func toolError(w http.ResponseWriter, err error) {
	status, message := http.StatusInternalServerError, "The operation failed."
	var shown *labtools.Error
	if errors.As(err, &shown) {
		message = shown.Message
		switch shown.Kind {
		case labtools.Invalid:
			status = http.StatusBadRequest
		case labtools.NotFound:
			status = http.StatusNotFound
		case labtools.Denied:
			status = http.StatusForbidden
		case labtools.Busy:
			status = http.StatusTooManyRequests
		case labtools.TooLarge:
			status = http.StatusRequestEntityTooLarge
		case labtools.Failed:
			status = http.StatusUnprocessableEntity
		}
	}
	http.Error(w, message, status)
}
