package svr4pkg

import (
	"strings"
	"testing"
)

func TestPkgmap(t *testing.T) {
	records, err := Read(strings.NewReader(`# Solaris package
: 2 3740 1026
1 i pkginfo
2 f none sbin/init 0555 root sys 600564 15531 774331966
s none dev/console=../devices/pseudo/cn@0:console
1 c none devices/pseudo/cn@0:console ? ? 0620 root tty
1 l none usr/bin/mv=../../usr/bin/cp
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 5 {
		t.Fatalf("got %d objects", len(records))
	}
	if r := records[1]; r.Part != 2 || r.Path != "sbin/init" || r.Mode != "0555" || r.Size != "600564" || r.Mtime != "774331966" {
		t.Fatalf("file: %+v", r)
	}
	if r := records[2]; r.Part != 1 || r.Type != "s" || r.Target != "../devices/pseudo/cn@0:console" {
		t.Fatalf("logical device: %+v", r)
	}
	if r := records[3]; r.Major != "?" || r.Minor != "?" || r.Group != "tty" {
		t.Fatalf("device metadata: %+v", r)
	}
	if records[4].Target != "../../usr/bin/cp" {
		t.Fatal("relative hardlink target lost")
	}
}
func TestMalformedPkgmap(t *testing.T) {
	for _, s := range []string{"1 f none", "1 s none link", "c none dev/x 23", "0 i pkginfo", "1 f none file 0999 root sys 0 0 0"} {
		if _, err := Read(strings.NewReader(s)); err == nil {
			t.Errorf("accepted malformed record %q", s)
		}
	}
}
