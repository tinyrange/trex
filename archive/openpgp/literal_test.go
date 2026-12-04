package openpgparchive

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/openpgp/packet"
)

func writeLiteral(t *testing.T, dst io.WriteCloser, data []byte) {
	t.Helper()
	if _, err := dst.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenNestedLiteral(t *testing.T) {
	passphrase := []byte("test archive passphrase")
	plain := bytes.Repeat([]byte("literal test data\n"), 150000)
	var encrypted, envelope bytes.Buffer
	config := &packet.Config{Rand: bytes.NewReader(bytes.Repeat([]byte{0xa5}, 128))}
	writer, err := openpgp.SymmetricallyEncrypt(&encrypted, passphrase, nil, config)
	if err != nil {
		t.Fatal(err)
	}
	writeLiteral(t, writer, plain)
	writer, err = packet.SerializeLiteral(nopWriteCloser{&envelope}, true, "encrypted", 0)
	if err != nil {
		t.Fatal(err)
	}
	writeLiteral(t, writer, encrypted.Bytes())
	outer, err := Open(&starfile.Bytes{Data: envelope.Bytes()}, nil, int64(encrypted.Len()))
	if err != nil {
		t.Fatal(err)
	}
	value, err := Builtin(nil, nil, starlark.Tuple{outer, starlark.MakeInt(len(plain)), starlark.Bytes(passphrase)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := value.(*File)
	if _, known := f.KnownSize(); known {
		t.Fatal("size should be determined lazily")
	}
	for _, off := range []int{0, 2<<20 + 3, 17} {
		var got [29]byte
		if _, err := f.ReadAt(got[:], int64(off)); err != nil || !bytes.Equal(got[:], plain[off:off+len(got)]) {
			t.Fatalf("read at %d: %q, %v", off, got, err)
		}
	}
	if size := f.Size(); size != int64(len(plain)) {
		t.Fatalf("size: %d", size)
	}
	var tail [5]byte
	if n, err := f.ReadAt(tail[:], int64(len(plain)-2)); n != 2 || err != io.EOF || !bytes.Equal(tail[:n], plain[len(plain)-2:]) {
		t.Fatalf("read at end: %d, %q, %v", n, tail, err)
	}
	if _, err := Open(outer, []byte("incorrect"), int64(len(plain))); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	limited, err := Open(outer, passphrase, int64(len(plain)-1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limited.ReadAt(tail[:], int64(len(plain)-len(tail))); err == nil || !strings.Contains(err.Error(), "maximum_bytes") {
		t.Fatalf("decoded limit: %v", err)
	}
}

func TestTruncatedLiteral(t *testing.T) {
	// An old-format literal declaring ten payload bytes, with only three present.
	source := &starfile.Bytes{Data: []byte{0xac, 16, 'b', 0, 0, 0, 0, 0, 'a', 'b', 'c'}}
	f, err := Open(source, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if _, err := f.ReadAt(got[:], 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated literal: %v", err)
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
