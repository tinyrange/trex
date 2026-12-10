package androidsparse

import (
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	var verify bool
	if err := starlark.UnpackArgs("android_sparse", args, kwargs, "file", &value, "verify?", &verify); err != nil {
		return nil, err
	}
	source, ok := value.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("android_sparse: expected a file")
	}
	image, err := Open(source, verify)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("android-sparse.raw", image), nil
}
