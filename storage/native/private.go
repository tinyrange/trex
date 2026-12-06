package native

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	starvalue "github.com/tinyrange/trex/script/value"
	"go.starlark.net/starlark"
)

// PrivateStore exposes owner-only persistent byte values to a trusted host application.
// A generator runs only on a cache miss. Concurrent initializers read the published winner.
func PrivateStore() starlark.Value {
	return starvalue.NewRecord(starlark.StringDict{"open": starlark.NewBuiltin("open", openPrivateStore)})
}

func openPrivateStore(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var environment, name string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "environment", &environment, "name", &name); err != nil {
		return nil, err
	}
	base, err := privateLocation(environment, name)
	if err != nil {
		return nil, err
	}
	return starvalue.NewRecord(starlark.StringDict{"get_or_create": starlark.NewBuiltin("get_or_create", func(t *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var suffix string
		var maximum int
		var generate starlark.Callable
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "suffix", &suffix, "generate", &generate, "maximum_bytes", &maximum); err != nil {
			return nil, err
		}
		if strings.ContainsAny(suffix, `/\:`) || maximum <= 0 || int64(maximum) >= math.MaxInt64 {
			return nil, errors.New("invalid private record suffix or size limit")
		}
		value, err := readOrCreate(base+suffix, maximum, func() ([]byte, error) {
			v, err := starlark.Call(t, generate, nil, nil)
			if err != nil {
				return nil, err
			}
			data, ok := v.(starlark.Bytes)
			if !ok {
				return nil, errors.New("private record generator must return bytes")
			}
			return []byte(data), nil
		})
		defer clear(value)
		return starlark.Bytes(value), err
	})}), nil
}

func readOrCreate(path string, maximum int, generate func() ([]byte, error)) ([]byte, error) {
	file, err := openPrivateFile(path, int64(maximum))
	if errors.Is(err, os.ErrNotExist) {
		err = writeNewSecret(path, func(w io.Writer) error {
			data, err := generate()
			if err != nil {
				return err
			}
			defer clear(data)
			if len(data) > maximum {
				return errors.New("private record exceeds size limit")
			}
			_, err = w.Write(data)
			return err
		})
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		file, err = openPrivateFile(path, int64(maximum))
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if len(data) > maximum {
		clear(data)
		return nil, errors.New("private record exceeds size limit")
	}
	return data, err
}

func openPrivateFile(path string, maximum int64) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > maximum {
		return nil, errors.New("expected a regular private file with mode 0600")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !os.SameFile(info, actual) || actual.Mode().Perm() != 0o600 || actual.Size() > maximum {
		file.Close()
		return nil, errors.New("the private file changed while opening it")
	}
	return file, nil
}

func writeNewSecret(path string, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".private-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	writeErr := write(file)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	// Publish the complete value while preserving one created by another start.
	return os.Link(file.Name(), path)
}

// privateLocation resolves a configured private file path. The default directory is private.
func privateLocation(environment, relative string) (string, error) {
	if !filepath.IsLocal(relative) {
		return "", errors.New("private store name must be relative")
	}
	if path := os.Getenv(environment); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, filepath.FromSlash(relative))
	return path, os.MkdirAll(filepath.Dir(path), 0700)
}
