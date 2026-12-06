package tararchive

import (
	"archive/tar"
	"bytes"
	"fmt"
	"go.starlark.net/starlark"
	"io"
	"path"
	"strings"

	"github.com/tinyrange/trex/auto"
	"github.com/tinyrange/trex/auto/adapter"
	"github.com/tinyrange/trex/storage"
)

func hasHeader(reader io.Reader) bool {
	_, err := tar.NewReader(reader).Next()
	return err == nil
}

// HasHeaderBuiltin recognizes a valid first tar member without reading the archive contents.
func HasHeaderBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "file", &source); err != nil {
		return nil, err
	}
	file, ok := source.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("expected file, got %s", source.Type())
	}
	return starlark.Bool(hasHeader(&streamInput{source: file})), nil
}

func init() {
	auto.Register("tar", 90, func(prefix []byte, source storage.Reader, options auto.Options) (auto.View, error) {
		if len(prefix) < 512 {
			return nil, auto.ErrNoMatch
		}
		if !hasHeader(bytes.NewReader(prefix)) {
			// Zero sectors are not a positive archive signature. Accept an empty
			// archive only when the containing tree supplies an explicit .tar name.
			if options.Source == nil || !strings.EqualFold(path.Ext(options.Source.Path), ".tar") || len(prefix) < 1024 || !bytes.Equal(prefix[:1024], make([]byte, 1024)) {
				return nil, auto.ErrNoMatch
			}
		}
		if sized, ok := source.(interface{ KnownSize() (int64, bool) }); ok {
			if _, known := sized.KnownSize(); !known {
				return newStreamView(source, options.MaxEntries), nil
			}
		}
		value, err := Open(adapter.File(source), options.MaxEntries)
		if err != nil {
			return nil, err
		}
		return adapter.Parsed(value, options)
	})
}
