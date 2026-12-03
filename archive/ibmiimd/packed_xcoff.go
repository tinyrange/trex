package ibmiimd

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/auto"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// The RS540 language tables retain the 20-byte XCOFF32 file header and its
// 300-byte auxiliary header. The section table, section data and symbols
// are stored together in one byte-aligned LIC frame.
const languageXCOFFHeader = 320

func packedXCOFFHeader(b []byte) bool {
	const h = languageXCOFFHeader
	be := binary.BigEndian
	return len(b) >= h+28 && be.Uint16(b) == 0x01df && be.Uint16(b[2:]) == 2 && be.Uint16(b[16:]) == h-20 &&
		be.Uint64(b[h+8:]) == 0 && be.Uint32(b[h+16:]) == 0x03000080
}

// OpenPackedXCOFF expands the byte-aligned RS540 language object and preserves its XCOFF32 headers.
func OpenPackedXCOFF(source storage.Reader, maximumBytes int64) (storage.Reader, error) {
	const h = languageXCOFFHeader
	var prefix [h + 28]byte
	if source == nil || maximumBytes <= h {
		return nil, fmt.Errorf("ibmi packed XCOFF: invalid input or expansion budget")
	}
	if _, err := starfile.ReadFullAt(source, prefix[:], 0); err != nil {
		return nil, err
	}
	if !packedXCOFFHeader(prefix[:]) {
		return nil, fmt.Errorf("ibmi packed XCOFF: unsupported frame envelope")
	}
	be := binary.BigEndian
	stored, expanded := int64(be.Uint32(prefix[h:])), int64(be.Uint32(prefix[h+4:]))
	frameSize := int64(be.Uint32(prefix[h+20:]))
	if stored != frameSize+16 || stored > source.Size()-h || stored > maxObjectFrame-h || frameSize < 16 ||
		expanded == 0 || expanded > min(maximumBytes, maxObjectFrame)-h || expanded != int64(be.Uint32(prefix[h+24:])) {
		return nil, fmt.Errorf("ibmi packed XCOFF: inconsistent sizes or expansion budget")
	}
	payload, err := openObjectFrame(io.NewSectionReader(source, h+16, frameSize), expanded)
	if err != nil {
		return nil, err
	}
	return storage.Compose(storage.Range{Source: source, Length: h}, storage.Range{Source: payload, Length: expanded})
}

func init() {
	// A packed object retains the XCOFF magic; inspect it before XCOFF32.
	auto.Register("ibmi_packed_xcoff", 29, func(prefix []byte, source storage.Reader, o auto.Options) (auto.View, error) {
		if !packedXCOFFHeader(prefix) {
			return nil, auto.ErrNoMatch
		}
		file, err := OpenPackedXCOFF(source, o.MaxExpandedBytes)
		if err != nil {
			return nil, err
		}
		return auto.Tree([]auto.Entry{{Name: "expanded.xcoff", Kind: "file", Reader: file}}, o)
	})
}
