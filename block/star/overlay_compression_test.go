package star

import (
	"bytes"
	"testing"

	"go.starlark.net/starlark"
)

func TestCompressedOverlayPartialRewriteAndSnapshot(t *testing.T) {
	base := testBlockDevice(t, 12288)
	v, err := blockOverlayBuiltin(nil, nil, starlark.Tuple{NewValue("base", base)}, []starlark.Tuple{{starlark.String("chunk_size"), starlark.MakeInt(4096)}, {starlark.String("compress"), starlark.True}})
	if err != nil {
		t.Fatal(err)
	}
	device, err := AsDevice(v)
	if err != nil {
		t.Fatal(err)
	}
	d := device.(*overlayBlockDevice)
	original := bytes.Repeat([]byte("Windows "), 1024)
	if _, err = d.WriteAt(original, 0); err != nil {
		t.Fatal(err)
	}
	if !d.chunks[0].compressed || cap(d.chunks[0].data) >= 4096 {
		t.Fatal("compressible chunk retained its uncompressed backing")
	}
	snap, err := d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.WriteAt([]byte("abcdefg"), 4093); err != nil {
		t.Fatal(err)
	}
	found := make([]byte, 16)
	if _, err = snap.ReadAt(found, 4088); err != nil || !bytes.Equal(found, original[4088:4104]) {
		t.Fatalf("snapshot = %q, %v", found, err)
	}
	if _, err = d.ReadAt(found, 4088); err != nil || string(found[5:12]) != "abcdefg" {
		t.Fatalf("partial update = %q, %v", found, err)
	}
}
