package alpine

import (
	"strings"
	"testing"

	"github.com/tinyrange/trex/archive/apk"
)

func TestSelectTakesTheListedVersion(t *testing.T) {
	index := []apk.Package{
		{Repository: "main", Record: apk.Record{Name: "musl", Version: "1.2.5-r14"}},
		{Repository: "main", Record: apk.Record{Name: "curl", Version: "8.14.1-r2"}},
		{Repository: "community", Record: apk.Record{Name: "curl", Version: "9.0.0-r0"}},
		{Repository: "community", Record: apk.Record{Name: "htop", Version: "3.4.1-r0"}},
	}
	// A bare name takes the first repository that lists it, a qualified name
	// only its own, and a package named twice is selected once.
	selected, err := Select(index, []string{"curl", "htop", "community/curl", "main/curl"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, pkg := range selected {
		ids = append(ids, pkg.ID())
	}
	if got := strings.Join(ids, " "); got != "main/curl=8.14.1-r2 community/htop=3.4.1-r0 community/curl=9.0.0-r0" {
		t.Fatalf("selected %s", got)
	}
	if _, err := Select(index, []string{"main/htop"}); err == nil || !strings.Contains(err.Error(), "main repository does not list htop") {
		t.Fatalf("a package outside the named repository = %v", err)
	}
	if _, err := Select(index, []string{"musl=1.2.5-r14"}); err == nil {
		t.Fatal("a version was accepted in a package name")
	}
}
