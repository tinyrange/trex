// Package openpgparchive reads OpenPGP literal data for archive inspection.
package openpgparchive

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"sync"

	"github.com/tinyrange/trex/storage"
	"golang.org/x/crypto/openpgp"
)

// File is a bounded-memory view of an OpenPGP literal. Backward reads outside
// the current window reopen the message and replay it. A File inspects the
// unverified literal. The backing source must remain unchanged while in use.
type File struct {
	source     storage.Reader
	passphrase []byte
	maximum    int64

	mu     sync.Mutex
	reader io.Reader
	window []byte
	offset int64
	size   int64
	known  bool
	err    error
}

// Open opens one binary OpenPGP message. A passphrase is used only for
// symmetric encryption. A nil passphrase is appropriate for a signed or
// plaintext message. The positive maximum bounds the literal's output bytes.
func Open(source storage.Reader, passphrase []byte, maximum int64) (*File, error) {
	if source == nil || maximum <= 0 {
		return nil, fmt.Errorf("openpgp: expected a source and positive maximum_bytes")
	}
	f := &File{source: source, maximum: maximum}
	if passphrase != nil {
		f.passphrase = append([]byte{}, passphrase...)
	}
	if err := f.reset(); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *File) reset() error {
	size := int64(math.MaxInt64)
	if stream, ok := f.source.(interface{ KnownSize() (int64, bool) }); ok {
		if knownSize, known := stream.KnownSize(); known {
			size = knownSize
		}
	} else {
		size = f.source.Size()
	}
	if size < 0 {
		return fmt.Errorf("openpgp: invalid source size")
	}
	input := bufio.NewReaderSize(io.NewSectionReader(f.source, 0, size), 64<<10)
	tried := false
	prompt := func(_ []openpgp.Key, symmetric bool) ([]byte, error) {
		if tried || !symmetric || f.passphrase == nil {
			return nil, fmt.Errorf("symmetric passphrase missing or incorrect")
		}
		tried = true
		return f.passphrase, nil
	}
	message, err := openpgp.ReadMessage(input, openpgp.EntityList(nil), prompt, nil)
	if err != nil {
		return fmt.Errorf("openpgp: %w", err)
	}
	f.reader = message.UnverifiedBody
	f.window = f.window[:0]
	f.offset = 0
	return nil
}

// advance reads the next window and distinguishes a clean EOF from truncation.
func (f *File) advance() error {
	if cap(f.window) == 0 {
		f.window = make([]byte, 0, 1<<20)
	}
	f.offset += int64(len(f.window))
	remaining := f.maximum - f.offset
	length := int64(cap(f.window))
	if remaining < length {
		length = remaining + 1
	}
	buf := f.window[:length]
	n := 0
	var err error
	for n < len(buf) {
		var count int
		count, err = f.reader.Read(buf[n:])
		n += count
		if err != nil {
			break
		}
		if count == 0 {
			err = io.ErrNoProgress
			break
		}
	}
	f.window = buf[:n]
	if int64(n) > remaining {
		f.err = fmt.Errorf("openpgp: literal exceeds maximum_bytes %d", f.maximum)
		return f.err
	}
	if err == io.EOF {
		f.size = f.offset + int64(n)
		f.known = true
		return nil
	}
	if err != nil {
		f.err = fmt.Errorf("openpgp: read literal at %d: %w", f.offset+int64(n), err)
	}
	return f.err
}

func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > math.MaxInt64-int64(len(p)) {
		return 0, fmt.Errorf("openpgp: invalid read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	n := 0
	for n < len(p) {
		if f.known && off >= f.size {
			return n, io.EOF
		}
		if off < f.offset {
			if err := f.reset(); err != nil {
				f.err = err
				return n, err
			}
		}
		if off >= f.offset+int64(len(f.window)) {
			if err := f.advance(); err != nil {
				return n, err
			}
			continue
		}
		copied := copy(p[n:], f.window[off-f.offset:])
		n += copied
		off += int64(copied)
	}
	return n, nil
}

func (f *File) KnownSize() (int64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.size, f.known && f.err == nil
}

func (f *File) Size() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	for !f.known && f.err == nil {
		_ = f.advance()
	}
	if f.err != nil {
		return -1
	}
	return f.size
}
