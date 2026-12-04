package star

import (
	"archive/tar"
	"bytes"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

type tarWithoutSize struct {
	*starfile.Bytes
	highest int64
}

func (*tarWithoutSize) Size() int64 { panic("TAR stream size must not be requested") }

func (f *tarWithoutSize) ReadAt(p []byte, offset int64) (int, error) {
	n, err := f.Bytes.ReadAt(p, offset)
	f.highest = max(f.highest, offset+int64(n))
	return n, err
}

func TestTarStreamBuiltinPagesWithoutSizingOrProbingSource(t *testing.T) {
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for _, payload := range []string{"first", "second"} {
		if err := w.WriteHeader(&tar.Header{Name: "nested/entry", Size: int64(len(payload)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	source := &tarWithoutSize{Bytes: &starfile.Bytes{Data: archive.Bytes()}}
	value, err := TarStreamBuiltin(nil, nil, starlark.Tuple{source}, nil)
	if err != nil || source.highest != 0 {
		t.Fatalf("open read %d bytes: %v", source.highest, err)
	}
	node := value.(*Value).Node
	for index, want := range []string{"first", "second"} {
		page, next, _, complete, err := node.ChildPage(index, 1)
		if err != nil || len(page) != 1 || next != index+1 || complete {
			t.Fatalf("page %d: %v %d %v %v", index, page, next, complete, err)
		}
		if wantEnd := int64(1024*index + 512); source.highest != wantEnd {
			t.Fatalf("page %d read through %d, want %d", index, source.highest, wantEnd)
		}
		if path := page[0].Summary().Attributes["original_path"]; path != "nested/entry" {
			t.Fatal(path)
		}
		got, err := starfile.ReadAll(page[0].Reader())
		if err != nil || string(got) != want {
			t.Fatalf("payload: %q, %v", got, err)
		}
	}
	if page, _, total, complete, err := node.ChildPage(2, 1); err != nil || len(page) != 0 || total != 2 || !complete {
		t.Fatalf("EOF: %v %d %v %v", page, total, complete, err)
	}
}
