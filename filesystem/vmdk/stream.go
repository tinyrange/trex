// Package vmdk reads standalone VMware streamOptimized sparse extents.
// The final sparse header points to a grain directory and grain tables.
// All sector numbers in those structures are relative to the source extent.
package vmdk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

const sector = 512

var le = binary.LittleEndian

type Image struct {
	source      storage.Reader
	size, grain int64
	grains      []uint32
	end         int64
}

func Open(f storage.Reader) (*Image, error) {
	end := f.Size() - 3*sector
	if end < sector || f.Size()%sector != 0 {
		return nil, fmt.Errorf("vmdk: truncated stream")
	}
	var h [sector]byte
	var tail [3 * sector]byte
	if _, e := starfile.ReadFullAt(f, h[:], 0); e != nil {
		return nil, e
	}
	if _, e := starfile.ReadFullAt(f, tail[:], end); e != nil {
		return nil, e
	}
	footer := tail[sector : 2*sector]
	if string(h[:4]) != "KDMV" || le.Uint32(h[4:]) != 3 || le.Uint32(h[8:])&0x30000 != 0x30000 || le.Uint16(h[77:]) != 1 || le.Uint64(h[56:]) != ^uint64(0) {
		return nil, fmt.Errorf("vmdk: expected streamOptimized deflate extent")
	}
	if le.Uint64(tail[:]) != 1 || le.Uint32(tail[8:]) != 0 || le.Uint32(tail[12:]) != 3 || !bytes.Equal(h[:56], footer[:56]) || !bytes.Equal(h[64:79], footer[64:79]) || !bytes.Equal(tail[2*sector:], make([]byte, sector)) {
		return nil, fmt.Errorf("vmdk: invalid footer or end marker")
	}
	sectors, grainSize := le.Uint64(h[12:]), le.Uint64(h[20:])
	ptes := uint64(le.Uint32(h[44:]))
	if sectors == 0 || sectors > 1<<40 || grainSize == 0 || grainSize > 2048 || grainSize&(grainSize-1) != 0 || ptes == 0 || ptes > 1<<16 {
		return nil, fmt.Errorf("vmdk: invalid geometry")
	}
	ng := (sectors + grainSize - 1) / grainSize
	if ng > 1<<24 {
		return nil, fmt.Errorf("vmdk: too many grains")
	}
	maxSector := uint64(end / sector)
	readAt := func(start uint64, size int) ([]byte, error) {
		if start == 0 || start >= maxSector || uint64(size) > (maxSector-start)*sector {
			return nil, fmt.Errorf("vmdk: metadata outside extent")
		}
		b := make([]byte, size)
		_, err := starfile.ReadFullAt(f, b, int64(start)*sector)
		return b, err
	}
	ds, dl := le.Uint64(h[28:]), le.Uint64(h[36:])
	if dl == 0 || dl > 2048 {
		return nil, fmt.Errorf("vmdk: invalid descriptor size")
	}
	desc, err := readAt(ds, int(dl)*sector)
	if err != nil {
		return nil, err
	}
	standalone := false
	for _, line := range strings.Split(string(bytes.TrimRight(desc, "\x00")), "\n") {
		if strings.TrimSpace(line) == "parentCID=ffffffff" {
			standalone = true
		}
	}
	if !standalone {
		return nil, fmt.Errorf("vmdk: missing standalone disk descriptor")
	}
	dirs, err := readAt(le.Uint64(footer[56:]), int((ng+ptes-1)/ptes)*4)
	if err != nil {
		return nil, err
	}
	im := &Image{source: f, size: int64(sectors) * sector, grain: int64(grainSize) * sector, grains: make([]uint32, ng), end: end}
	first := le.Uint64(h[64:])
	if first == 0 || first > maxSector {
		return nil, fmt.Errorf("vmdk: invalid data start")
	}
	for i := 0; i < len(dirs)/4; i++ {
		table := le.Uint32(dirs[i*4:])
		if table == 0 {
			continue
		}
		base := i * int(ptes)
		n := min(int(ptes), len(im.grains)-base)
		entries, err := readAt(uint64(table), n*4)
		if err != nil {
			return nil, err
		}
		for j := 0; j < n; j++ {
			address := le.Uint32(entries[j*4:])
			if address != 0 && (uint64(address) < first || uint64(address) >= maxSector) {
				return nil, fmt.Errorf("vmdk: grain outside extent")
			}
			im.grains[base+j] = address
		}
	}
	return im, nil
}

func (im *Image) Size() int64 { return im.size }

func (im *Image) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("vmdk: negative offset")
	}
	n := 0
	for n < len(p) && off < im.size {
		idx := off / im.grain
		within := off % im.grain
		count := min(int64(len(p)-n), im.grain-within, im.size-off)
		dst := p[n : n+int(count)]
		if im.grains[idx] == 0 {
			clear(dst)
		} else {
			physical := int64(im.grains[idx]) * sector
			var marker [12]byte
			if _, err := starfile.ReadFullAt(im.source, marker[:], physical); err != nil {
				return n, err
			}
			length := int64(le.Uint32(marker[8:]))
			if le.Uint64(marker[:]) != uint64(idx*im.grain/sector) || length <= 0 || length > im.grain+sector || length > im.end-physical-12 {
				return n, fmt.Errorf("vmdk: invalid compressed grain marker")
			}
			z, err := zlib.NewReader(io.NewSectionReader(im.source, physical+12, length))
			if err != nil {
				return n, err
			}
			data, err := io.ReadAll(io.LimitReader(z, im.grain+1))
			z.Close()
			if err != nil {
				return n, err
			}
			if int64(len(data)) != im.grain {
				return n, fmt.Errorf("vmdk: invalid inflated grain size")
			}
			copy(dst, data[within:within+count])
		}
		off += count
		n += int(count)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs("vmdk_stream", args, kwargs, "file", &source); err != nil {
		return nil, err
	}
	f, ok := source.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("vmdk_stream: expected a file")
	}
	r, err := Open(f)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("VMDK disk", r), nil
}
