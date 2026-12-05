package shell

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func runKorn(t *testing.T, script string) string {
	t.Helper()
	var out bytes.Buffer
	files, err := NewMemoryFS(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), strings.NewReader(script), "korn", Config{FS: files, Dir: "/", Stdout: &out, Stderr: &out, MaxSteps: 100000, Dialect: "mksh"})
	if err != nil {
		t.Fatal(err, out.String())
	}
	return out.String()
}

func TestKornArraysLetAndLocal(t *testing.T) {
	got := runKorn(t, `
list[0]="rm -f"
add() { list[${#list[*]}]=$1; }
add a; add b
echo "${list[*]}" ${#list[*]}
set -A letters p q r
i=1; echo ${letters[$i]}
c=1; let c=c+2; echo $c
v=outer
f() { local v=inner n=3; echo $v $n; }
f; echo $v "${n-unset}"
: ${extra[0]:=x}; echo ${extra[0]}
U=c; echo $((16#$U+256))
`)
	want := "rm -f a b 3\nq\n3\ninner 3\nouter unset\nx\n268\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPOSIXDialectRejectsArrays(t *testing.T) {
	var out bytes.Buffer
	files, _ := NewMemoryFS(1 << 20)
	if _, err := Run(context.Background(), strings.NewReader("let x=1\n"), "posix", Config{FS: files, Dir: "/", Stdout: &out, Stderr: &out, MaxSteps: 1000}); err == nil {
		t.Fatal("POSIX dialect accepted let")
	}
}
