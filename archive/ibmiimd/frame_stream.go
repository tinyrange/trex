package ibmiimd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// OpenFrameStream indexes the byte-aligned LIC frames used on RS540 optical
// media. The uncounted stream may end at EOF or have zero fill to an optical
// sector (RS540-G) or a 4 KiB page (RS545-F).
func OpenFrameStream(source storage.Reader, maximumFrames int, maximumBytes int64) (storage.Reader, error) {
	if source == nil || maximumFrames < 1 || maximumBytes < 0 {
		return nil, fmt.Errorf("ibmi frame stream: invalid source or budget")
	}
	var frames []Frame
	var pos, expanded int64
	size := source.Size()
	var h [12]byte
	for pos < size {
		remaining := size - pos
		if _, err := starfile.ReadFullAt(source, h[:min(int64(len(h)), remaining)], pos); err != nil {
			return nil, err
		}
		if remaining < 12 || binary.BigEndian.Uint32(h[:]) != 0x03000080 {
			sectorFill := size%2048 == 0 && remaining < 2048
			pageFill := size%4096 == 0 && remaining < 4096
			if len(frames) == 0 || !(sectorFill || pageFill) {
				return nil, fmt.Errorf("ibmi frame stream: invalid trailing bytes at %d", pos)
			}
			tail := make([]byte, remaining)
			if _, err := starfile.ReadFullAt(source, tail, pos); err != nil {
				return nil, err
			}
			if bytes.Count(tail, []byte{0}) != len(tail) {
				return nil, fmt.Errorf("ibmi frame stream: nonzero sector fill")
			}
			break
		}
		stored := binary.BigEndian.Uint32(h[4:])
		out := binary.BigEndian.Uint32(h[8:])
		if len(frames) >= maximumFrames || stored < 16 || stored > 65536 || int64(stored) > remaining || out == 0 || out > 32768 || (maximumBytes > 0 && int64(out) > maximumBytes-expanded) {
			return nil, fmt.Errorf("ibmi frame stream: invalid extent or budget at %d", pos)
		}
		frames = append(frames, Frame{Offset: pos, Stored: stored, Expanded: out, OutputOffset: expanded})
		expanded += int64(out)
		pos += int64(stored)
	}
	if len(frames) == 0 {
		return nil, fmt.Errorf("ibmi frame stream: empty stream")
	}
	return &packedReader{source: source, frames: frames, size: expanded, cachedIndex: -1, byteAligned: true}, nil
}
