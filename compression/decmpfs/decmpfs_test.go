package decmpfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"testing"
)

func TestStoredInlineBorrowedAndBounds(t *testing.T) {
	b := make([]byte, 17)
	copy(b, "fpmc")
	binary.LittleEndian.PutUint32(b[4:], 9)
	binary.LittleEndian.PutUint64(b[8:], 3)
	b[16] = 0xcc
	b = append(b, []byte("abc")...)
	f, kind, err := Open(bytes.NewReader(b), nil)
	if err != nil || kind != 9 {
		t.Fatalf("open %d %v", kind, err)
	}
	b[17] = 'A'
	got := make([]byte, 5)
	if n, err := f.ReadAt(got, 1); n != 2 || err != io.EOF || string(got[:n]) != "bc" {
		t.Fatalf("partial %q %v", got, err)
	}
	if _, err := f.ReadAt(got[:3], 0); err != nil || string(got[:3]) != "Abc" {
		t.Fatalf("borrowed %q %v", got, err)
	}
	for _, edit := range []func([]byte) []byte{
		func(b []byte) []byte { b[16] = 0; return b },
		func(b []byte) []byte { return b[:len(b)-1] },
		func(b []byte) []byte { return append(b, 0) },
		func(b []byte) []byte { binary.LittleEndian.PutUint64(b[8:], ^uint64(0)); return b },
	} {
		bad := edit(append([]byte(nil), b...))
		if _, _, err := Open(bytes.NewReader(bad), nil); err == nil {
			t.Fatal("accepted malformed stored inline")
		}
	}
}

func TestResourceAllocationTailAndZlibValidation(t *testing.T) {
	plain := bytes.Repeat([]byte("native bytes"), 100)
	var packed bytes.Buffer
	z := zlib.NewWriter(&packed)
	if _, err := z.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	b := append(append([]byte(nil), packed.Bytes()...), bytes.Repeat([]byte{0xa5}, 342)...)
	got, err := inflate(bytes.NewReader(b), 0, int64(len(b)), int64(len(plain)), true, false)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("resource tail: %v", err)
	}
	if _, err := inflate(bytes.NewReader(b), 0, int64(len(b)), int64(len(plain)), false, false); err == nil {
		t.Fatal("inline framing accepted allocation tail")
	}
	if _, err := inflate(bytes.NewReader(b), 0, int64(len(b)), int64(len(plain)-1), true, false); err == nil {
		t.Fatal("ignored logical length")
	}
	b[packed.Len()-1] ^= 1
	if _, err := inflate(bytes.NewReader(b), 0, int64(len(b)), int64(len(plain)), true, false); err == nil {
		t.Fatal("ignored zlib checksum")
	}
}

// lzvnLiterals encodes short literal runs followed by the LZVN end token.
func lzvnLiterals(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		n := min(len(b), 15)
		out = append(out, 0xe0|byte(n))
		out = append(out, b[:n]...)
		b = b[n:]
	}
	return append(out, 6, 0, 0, 0, 0, 0, 0, 0)
}

func TestLZVNInlineAndResourceChunks(t *testing.T) {
	header := func(kind uint32, size int) []byte {
		b := make([]byte, 16)
		copy(b, "fpmc")
		binary.LittleEndian.PutUint32(b[4:], kind)
		binary.LittleEndian.PutUint64(b[8:], uint64(size))
		return b
	}
	inline := append(header(7, 11), lzvnLiterals([]byte("hello, lzvn"))...)
	f, kind, err := Open(bytes.NewReader(inline), nil)
	if err != nil || kind != 7 {
		t.Fatalf("open inline %d %v", kind, err)
	}
	if got, err := io.ReadAll(io.NewSectionReader(f, 0, f.Size())); err != nil || string(got) != "hello, lzvn" {
		t.Fatalf("inline %q %v", got, err)
	}

	// Two chunks: the first stored (0x06 marker), the second LZVN-encoded.
	first := bytes.Repeat([]byte{'a'}, compressionBlock)
	second := []byte("tail bytes")
	chunks := [][]byte{append([]byte{6}, first...), lzvnLiterals(second)}
	table := make([]byte, 12)
	offset := uint32(len(table))
	binary.LittleEndian.PutUint32(table, offset)
	for i, c := range chunks {
		offset += uint32(len(c))
		binary.LittleEndian.PutUint32(table[4*(i+1):], offset)
	}
	resource := append(table, append(chunks[0], chunks[1]...)...)
	f, kind, err = Open(bytes.NewReader(header(8, compressionBlock+len(second))), bytes.NewReader(resource))
	if err != nil || kind != 8 {
		t.Fatalf("open resource %d %v", kind, err)
	}
	got, err := io.ReadAll(io.NewSectionReader(f, 0, f.Size()))
	if err != nil || !bytes.Equal(got, append(first, second...)) {
		t.Fatalf("resource %d bytes %v", len(got), err)
	}
	bad := append([]byte(nil), resource...)
	binary.LittleEndian.PutUint32(bad, 8)
	if _, _, err := Open(bytes.NewReader(header(8, compressionBlock+len(second))), bytes.NewReader(bad)); err == nil {
		t.Fatal("accepted malformed LZVN chunk table")
	}
}
