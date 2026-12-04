//go:build !linux && !freebsd && !darwin

package native

import (
	"errors"
	"os"
)

func deviceSize(*os.File) (int64, error) {
	return 0, errors.ErrUnsupported
}
