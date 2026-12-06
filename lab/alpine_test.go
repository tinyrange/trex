package lab

import (
	"slices"
	"strings"
	"testing"

	"github.com/tinyrange/trex/archive/apk"
	"github.com/tinyrange/trex/archive/apk/alpine"
)

func TestAlpineSelectionsFollowTheIndex(t *testing.T) {
	index := []apk.Package{
		{Repository: "main", Record: apk.Record{Name: "musl", Version: "1.2.5-r14"}},
		{Repository: "main", Record: apk.Record{Name: "curl", Version: "8.14.1-r2"}},
		{Repository: "community", Record: apk.Record{Name: "curl", Version: "9.0.0-r0"}},
		{Repository: "community", Record: apk.Record{Name: "htop", Version: "3.4.1-r0"}},
	}
	if pkg, ok := alpine.Current(index, "main", "curl"); !ok || pkg.Version != "8.14.1-r2" {
		t.Fatalf("current main curl = %+v, %v", pkg, ok)
	}
	if _, ok := alpine.Current(index, "community", "musl"); ok {
		t.Fatal("a package was found in a repository that does not list it")
	}
	// A listed version is kept, a retired one moves to its successor in the
	// same repository, and two selections of one package become one.
	selected, moved, err := currentSelections(index, []string{"community/htop=3.4.1-r0", "main/curl=8.14.1-r1", "main/curl=8.14.1-r2"})
	if err != nil || !slices.Equal(selected, []string{"community/htop=3.4.1-r0", "main/curl=8.14.1-r2"}) {
		t.Fatalf("selected %v, %v", selected, err)
	}
	if len(moved) != 1 || moved[0] != "curl 8.14.1-r1 is no longer published; using 8.14.1-r2" {
		t.Fatalf("moved %q", moved)
	}
	if _, _, err := currentSelections(index, []string{"community/gone=1.0-r0"}); err == nil || !strings.Contains(err.Error(), "gone is no longer in the community repository") {
		t.Fatalf("removed package = %v", err)
	}
}
