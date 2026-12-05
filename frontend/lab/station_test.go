package labfrontend

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinyrange/trex/lab"
	"github.com/tinyrange/trex/network/tn5250"
	"github.com/tinyrange/trex/network/tn5250/web5250"
)

func TestStationForwardsWithSessionToken(t *testing.T) {
	server, err := web5250.New()
	if err != nil {
		t.Fatal(err)
	}
	server.Publish(tn5250.Screen{Rows: []string{"Sign On"}, Records: 3}, "running")
	surface := lab.Surface{ID: "5250", Kind: "tn5250", Station: server}
	app := httpApp{}

	w := httptest.NewRecorder()
	app.station("/api/screen")(w, httptest.NewRequest("GET", "/api/nodes/i/surfaces/5250/station/screen?after=0", nil), surface)
	var screen struct {
		Rows    []string `json:"rows"`
		Records int      `json:"records"`
	}
	if w.Code != http.StatusOK || json.NewDecoder(w.Body).Decode(&screen) != nil || screen.Rows[0] != "Sign On" || screen.Records != 3 {
		t.Fatalf("screen: %d %+v", w.Code, screen)
	}

	w = httptest.NewRecorder()
	body := strings.NewReader(`{"records":3,"fields":{"0":"QSECOFR"},"key":"ENTER"}`)
	app.station("/api/input")(w, httptest.NewRequest("POST", "/api/nodes/i/surfaces/5250/station/input", body), surface)
	if w.Code != http.StatusAccepted {
		t.Fatalf("input: %d %s", w.Code, w.Body)
	}
	if in := server.Pending(); len(in) != 1 || in[0].Key != "ENTER" || in[0].Fields[0] != "QSECOFR" {
		t.Fatalf("queued input %+v", in)
	}

	w = httptest.NewRecorder()
	app.station("/api/screen")(w, httptest.NewRequest("GET", "/x", nil), lab.Surface{ID: "serial"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("a surface without a station answered %d", w.Code)
	}
}
