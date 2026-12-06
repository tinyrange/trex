package starlarkfrontend

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSessionRetainsGlobalsAcrossEvaluations(t *testing.T) {
	session, err := Program{Files: fstest.MapFS{}}.OpenSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	eval := func(source string) (string, error) {
		var out strings.Builder
		err := session.Eval(context.Background(), source, &out)
		return out.String(), err
	}
	for _, step := range []struct{ source, want string }{
		{"count = 2\nprint('set')", "set\n"},
		{"def double(x):\n    return x * 2\n\ncount = double(count)\ncount", "4\n"},
		{"_ + 1", "5\n"},
		{"None", ""},
		{`load("@stdlib//:doc.star", "identity")` + "\nidentity(count)", "4\n"},
	} {
		got, err := eval(step.source)
		if err != nil || got != step.want {
			t.Fatalf("%q = %q, %v; want %q", step.source, got, err, step.want)
		}
	}
	if _, err := eval("1 // 0"); err == nil || !strings.Contains(ErrorText(err), "division by zero") {
		t.Fatalf("division error = %v", err)
	}
	if _, err := eval("count +"); err == nil {
		t.Fatal("syntax error was accepted")
	}
	if got, err := eval("count"); err != nil || got != "4\n" {
		t.Fatalf("globals after errors = %q, %v", got, err)
	}
}

func TestSessionInterruptKeepsState(t *testing.T) {
	session, err := Program{Files: fstest.MapFS{}}.OpenSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Eval(context.Background(), "kept = 7", io.Discard); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = session.Eval(ctx, "while True:\n    pass\n", io.Discard)
	if err == nil || !strings.Contains(err.Error(), replInterruptReason) {
		t.Fatalf("interrupted loop = %v", err)
	}
	var out strings.Builder
	if err := session.Eval(context.Background(), "kept", &out); err != nil || out.String() != "7\n" {
		t.Fatalf("after interrupt = %q, %v", out.String(), err)
	}
}

func TestSessionCloseEndsEvaluation(t *testing.T) {
	session, err := Program{Files: fstest.MapFS{}}.OpenSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- session.Eval(context.Background(), "while True:\n    pass\n", io.Discard) }()
	time.Sleep(20 * time.Millisecond)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("evaluation survived Close")
	}
	if err := session.Eval(context.Background(), "1", io.Discard); err == nil {
		t.Fatal("closed session accepted a chunk")
	}
}

func TestReadStatement(t *testing.T) {
	lines := []string{"for i in range(2):\n", "    print(i)\n", "\n", "x = 1\n"}
	next := func() ([]byte, error) {
		if len(lines) == 0 {
			return nil, io.EOF
		}
		line := lines[0]
		lines = lines[1:]
		return []byte(line), nil
	}
	first, err := ReadStatement(next)
	if err != nil || first != "for i in range(2):\n    print(i)\n\n" {
		t.Fatalf("compound = %q, %v", first, err)
	}
	second, err := ReadStatement(next)
	if err != nil || second != "x = 1\n" {
		t.Fatalf("simple = %q, %v", second, err)
	}
	if _, err := ReadStatement(next); err != io.EOF {
		t.Fatalf("end = %v", err)
	}
}
