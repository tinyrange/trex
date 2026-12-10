// Package androidsparse exposes Android sparse images as raw block file views.
package androidsparse

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"sort"

	"github.com/tinyrange/trex/storage"
)

const (
	magic      = 0xed26ff3a
	headerSize = 28
	chunkSize  = 12
	maxChunks  = 1 << 20
	rawChunk   = 0xcac1
	fillChunk  = 0xcac2
	skipChunk  = 0xcac3
	crcChunk   = 0xcac4
)

type extent struct {
	start, end int64
	input      int64
	fill       [4]byte
	raw        bool
}

type checksum struct {
	offset int64
	value  uint32
}

type Image struct {
	source  storage.Reader
	size    int64
	extents []extent
}

// Open validates the sparse v1 layout and maps don't-care blocks to zero.
// verify also checks each CRC chunk and any checksum declared in the header.
func Open(source storage.Reader, verify bool) (*Image, error) {
	le := binary.LittleEndian
	var header [headerSize]byte
	if source == nil || source.Size() < headerSize {
		return nil, fmt.Errorf("Android sparse: truncated header")
	}
	if err := readAt(source, header[:], 0); err != nil {
		return nil, err
	}
	if le.Uint32(header[:]) != magic || le.Uint16(header[4:]) != 1 {
		return nil, fmt.Errorf("Android sparse: expected a v1 image")
	}
	headerBytes := int64(le.Uint16(header[8:]))
	chunkBytes := int64(le.Uint16(header[10:]))
	blockBytes := int64(le.Uint32(header[12:]))
	totalBlocks := int64(le.Uint32(header[16:]))
	totalChunks := int64(le.Uint32(header[20:]))
	if headerBytes < headerSize || headerBytes > source.Size() || chunkBytes < chunkSize ||
		blockBytes == 0 || blockBytes%4 != 0 || totalBlocks > math.MaxInt64/blockBytes ||
		totalChunks > maxChunks || totalChunks > (source.Size()-headerBytes)/chunkBytes {
		return nil, fmt.Errorf("Android sparse: invalid image geometry")
	}
	image := &Image{source: source, size: totalBlocks * blockBytes}
	var checks []checksum
	var record [chunkSize]byte
	offset, output := headerBytes, int64(0)
	for i := int64(0); i < totalChunks; i++ {
		if chunkBytes > source.Size()-offset {
			return nil, fmt.Errorf("Android sparse: truncated chunk %d", i)
		}
		if err := readAt(source, record[:], offset); err != nil {
			return nil, err
		}
		kind := le.Uint16(record[:])
		blocks := int64(le.Uint32(record[4:]))
		bytes := int64(le.Uint32(record[8:]))
		if bytes < chunkBytes || bytes > source.Size()-offset || blocks > (image.size-output)/blockBytes {
			return nil, fmt.Errorf("Android sparse: invalid length for chunk %d", i)
		}
		e := extent{start: output, end: output + blocks*blockBytes, input: offset + chunkBytes}
		payloadBytes := bytes - chunkBytes
		switch kind {
		case rawChunk:
			if payloadBytes != e.end-e.start {
				return nil, fmt.Errorf("Android sparse: invalid raw size for chunk %d", i)
			}
			e.raw = true
		case skipChunk:
			if payloadBytes != 0 {
				return nil, fmt.Errorf("Android sparse: unexpected data for don't-care chunk %d", i)
			}
		case fillChunk, crcChunk:
			if payloadBytes != 4 || kind == crcChunk && blocks != 0 {
				return nil, fmt.Errorf("Android sparse: invalid fill or CRC chunk %d", i)
			}
			if err := readAt(source, e.fill[:], e.input); err != nil {
				return nil, err
			}
			if kind == crcChunk && verify {
				checks = append(checks, checksum{output, le.Uint32(e.fill[:])})
			}
		default:
			return nil, fmt.Errorf("Android sparse: unknown chunk type %#x at index %d", kind, i)
		}
		if e.end > output {
			image.extents = append(image.extents, e)
		}
		offset += bytes
		output = e.end
	}
	if output != image.size {
		return nil, fmt.Errorf("Android sparse: chunk lengths do not cover the image")
	}
	if expected := le.Uint32(header[24:]); verify && expected != 0 {
		checks = append(checks, checksum{image.size, expected})
	}
	if len(checks) > 0 {
		reader := io.NewSectionReader(image, 0, image.size)
		hash := crc32.NewIEEE()
		var previous int64
		for _, check := range checks {
			if _, err := io.CopyN(hash, reader, check.offset-previous); err != nil {
				return nil, err
			}
			if hash.Sum32() != check.value {
				return nil, fmt.Errorf("Android sparse: CRC mismatch at expanded offset %#x", check.offset)
			}
			previous = check.offset
		}
	}
	return image, nil
}

func readAt(source storage.Reader, dst []byte, offset int64) error {
	n, err := source.ReadAt(dst, offset)
	if n == len(dst) && err == io.EOF {
		return nil
	}
	return err
}

func (i *Image) Size() int64 { return i.size }

func (i *Image) ReadAt(dst []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fmt.Errorf("Android sparse: negative read offset")
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if offset >= i.size {
		return 0, io.EOF
	}
	pos := sort.Search(len(i.extents), func(n int) bool { return i.extents[n].end > offset })
	done := 0
	for pos < len(i.extents) && done < len(dst) {
		e := i.extents[pos]
		part := dst[done : done+int(min(e.end-offset, int64(len(dst)-done)))]
		relative := offset - e.start
		if e.raw {
			n, err := i.source.ReadAt(part, e.input+relative)
			if err != nil && (err != io.EOF || n < len(part)) {
				return done + n, err
			}
		} else if e.fill == [4]byte{} {
			clear(part)
		} else {
			for n := range part {
				part[n] = e.fill[(relative+int64(n))&3]
			}
		}
		done += len(part)
		offset += int64(len(part))
		pos++
	}
	if done != len(dst) {
		return done, io.EOF
	}
	return done, nil
}
