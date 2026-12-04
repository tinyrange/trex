package openpgparchive

import (
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func (*File) WriteAt([]byte, int64) (int, error) {
	return 0, fmt.Errorf("openpgp literal is read-only")
}
func (*File) String() string        { return "<openpgp literal>" }
func (*File) Type() string          { return "file" }
func (*File) Freeze()               {}
func (*File) Truth() starlark.Bool  { return starlark.True }
func (*File) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable: file") }
func (*File) AttrNames() []string   { return starfile.AttrNames() }
func (f *File) Attr(name string) (starlark.Value, error) {
	return starfile.Attr(f, name), nil
}

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var maximum int64
	var passphrase starlark.Value
	if err := starlark.UnpackArgs("openpgp", args, kwargs, "file", &source, "maximum_bytes", &maximum, "passphrase?", &passphrase); err != nil {
		return nil, err
	}
	reader, ok := source.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("openpgp: expected file, got %s", source.Type())
	}
	var secret []byte
	if passphrase != nil && passphrase != starlark.None {
		value, ok := passphrase.(starlark.Bytes)
		if !ok {
			return nil, fmt.Errorf("openpgp: passphrase must be bytes")
		}
		secret = []byte(value)
	}
	return Open(reader, secret, maximum)
}
