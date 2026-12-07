package sshproxy

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

type testTerminal struct {
	input io.Reader
	bytes.Buffer
}

func (t *testTerminal) Read(p []byte) (int, error) { return t.input.Read(p) }
func (*testTerminal) Close() error                 { return nil }

func TestTelnetNegotiationAndLineEndings(t *testing.T) {
	in := []byte{
		iac, will, optionEcho, iac, do, optionType, iac, do, optionNAWS,
		iac, sb, optionType, 1, iac, se, iac, do, 42,
		'A', iac, iac, '\r', 0, 'B', '\r', '\n',
	}
	back := &testTerminal{input: iotest.OneByteReader(bytes.NewReader(in))}
	session := newTelnetStream(back, terminalSettings{Term: "vt100", terminalSize: terminalSize{Columns: 255, Rows: 24}})
	got, err := io.ReadAll(session)
	if err != nil || !bytes.Equal(got, []byte{'A', 255, '\r', 'B', '\r', '\n'}) {
		t.Fatalf("terminal text = %v, %v", got, err)
	}
	if err := session.resize(terminalSize{Columns: 80, Rows: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Write([]byte{'a', '\r'}); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Write([]byte{'\n', iac, '\n'}); err != nil {
		t.Fatal(err)
	}
	want := []byte{
		iac, do, optionEcho, iac, will, optionType, iac, will, optionNAWS,
		iac, sb, optionNAWS, 0, iac, iac, 0, 24, iac, se,
		iac, sb, optionType, 0, 'v', 't', '1', '0', '0', iac, se,
		iac, wont, 42, iac, sb, optionNAWS, 0, 80, 0, 50, iac, se,
		'a', '\r', '\n', iac, iac, '\r', '\n',
	}
	if !bytes.Equal(back.Bytes(), want) {
		t.Fatalf("sent %v, want %v", back.Bytes(), want)
	}
}
