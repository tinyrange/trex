package ibmiimd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/auto"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

const maxObjectFrame = 1 << 24 // MI segment size

// openObjectFrame reads one byte-aligned frame from a bounded object extent.
// These frames use the LIC dictionary but can expand beyond one optical block.
func openObjectFrame(frame storage.Reader, maximumBytes int64) (storage.Reader, error) {
	if frame.Size() < 16 || frame.Size() > maxObjectFrame {
		return nil, fmt.Errorf("ibmi object frame: invalid stored size")
	}
	var h [12]byte
	if _, err := starfile.ReadFullAt(frame, h[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	expanded := int64(be.Uint32(h[8:]))
	if be.Uint32(h[:]) != 0x03000080 || int64(be.Uint32(h[4:])) != frame.Size() ||
		expanded < 1 || expanded > min(maximumBytes, maxObjectFrame) {
		return nil, fmt.Errorf("ibmi object frame: invalid header or expansion budget")
	}
	raw := make([]byte, frame.Size())
	if _, err := starfile.ReadFullAt(frame, raw, 0); err != nil {
		return nil, err
	}
	out, info, err := decodeFrameWithLimits(raw, len(raw), int(expanded))
	if err != nil {
		return nil, err
	}
	if info.EndControlBits != 15 || !info.StopBit || !info.PostStopZero || info.PaddingBits > 8 {
		return nil, fmt.Errorf("ibmi object frame: invalid byte-aligned termination")
	}
	return bytes.NewReader(out), nil
}

// The short auxiliary envelope has no extension. The primary form includes
// another 16 bytes before its frame. Both lengths are explicit.
func programFrameOffset(h []byte) int {
	be := binary.BigEndian
	if len(h) < 20 || be.Uint32(h) != 0 {
		return 0
	}
	extension, offset := be.Uint32(h[8:]), be.Uint32(h[12:])
	if (extension != 0 && extension != 16) || offset != 32+extension {
		return 0
	}
	return int(offset)
}

// OpenProgramPayload expands a single frame in an RS540 saved program
// primary or auxiliary section. The source begins at its 32- or 48-byte
// envelope and may include trailing section padding.
func OpenProgramPayload(source storage.Reader, maximumBytes int64) (storage.Reader, error) {
	var h [20]byte
	if source == nil {
		return nil, fmt.Errorf("ibmi program payload: missing source")
	}
	if _, err := starfile.ReadFullAt(source, h[:], 0); err != nil {
		return nil, err
	}
	off := int64(programFrameOffset(h[:]))
	if off == 0 {
		return nil, fmt.Errorf("ibmi program payload: unsupported envelope")
	}
	n := int64(binary.BigEndian.Uint32(h[16:]))
	if n > source.Size()-off {
		return nil, fmt.Errorf("ibmi program payload: frame extends past section")
	}
	return openObjectFrame(io.NewSectionReader(source, off, n), maximumBytes)
}

func init() {
	auto.Register("ibmi_program_payload", 20, func(prefix []byte, source storage.Reader, o auto.Options) (auto.View, error) {
		off := programFrameOffset(prefix)
		if off == 0 || len(prefix) < off+12 || binary.BigEndian.Uint32(prefix[off:]) != 0x03000080 {
			return nil, auto.ErrNoMatch
		}
		payload, err := OpenProgramPayload(source, o.MaxExpandedBytes)
		if err != nil {
			return nil, err
		}
		return auto.Tree([]auto.Entry{{Name: "expanded.bin", Kind: "file", Reader: payload}}, o)
	})
}
