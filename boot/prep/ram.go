package prep

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/archive/compressed"
	"github.com/tinyrange/trex/storage"
)

const ramPage = 4096

// RAMDisk decodes the per-page UNIX compress streams of an AIX boot RAM disk.
func RAMDisk(image storage.Reader) (storage.Reader, error) {
	var h [24]byte
	if _, err := image.ReadAt(h[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	n := int(be.Uint16(h[4:]))
	limit := int64(be.Uint32(h[12:]))
	if be.Uint32(h[:]) != 0x01020304 || n == 0 || limit > image.Size() || limit < int64(24+n*12) {
		return nil, fmt.Errorf("AIX: invalid RAM disk header")
	}
	out := make([]byte, n*ramPage)
	for i := 0; i < n; i++ {
		var rec [12]byte
		if _, err := image.ReadAt(rec[:], 24+int64(i)*12); err != nil {
			return nil, err
		}
		off := int64(be.Uint32(rec[:]))
		size := int64(be.Uint16(rec[8:]))
		if off < int64(24+n*12) || size > ramPage || off+size > limit {
			return nil, fmt.Errorf("AIX: invalid RAM block %d", i)
		}
		dst := out[i*ramPage : (i+1)*ramPage]
		switch size {
		case 0:
		case ramPage:
			if _, err := image.ReadAt(dst, off); err != nil {
				return nil, err
			}
		default:
			// A 4 KiB input cannot exhaust a 13-bit dictionary.
			b := make([]byte, size+3)
			copy(b, []byte{0x1f, 0x9d, 0x8d})
			if _, err := image.ReadAt(b[3:], off); err != nil {
				return nil, err
			}
			p, err := compressed.Open(bytes.NewReader(b), "compress", ramPage)
			if err != nil {
				return nil, fmt.Errorf("AIX: RAM page %d: %w", i, err)
			}
			if p.Size() != ramPage {
				return nil, fmt.Errorf("AIX: RAM page %d decoded to %d bytes", i, p.Size())
			}
			if _, err = io.ReadFull(io.NewSectionReader(p, 0, ramPage), dst); err != nil {
				return nil, err
			}
		}
	}
	return bytes.NewReader(out), nil
}
