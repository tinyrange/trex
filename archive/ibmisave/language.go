package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/tinyrange/trex/archive/ibmiimd"
	"github.com/tinyrange/trex/binary/xcoff"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// RestoreLICLanguage builds the linked data section of an RS540 QLLDAT table
// at its LIC load address. The optional PTF record precedes the packed XCOFF.
func (o Object) RestoreLICLanguage(address uint64) (storage.Reader, error) {
	if o.Type != 0x1906 || o.Release != 0x4100 || o.TargetRelease != 0x4105 || len(o.Sections) != 2 || o.Sections[0].Data == nil {
		return nil, fmt.Errorf("ibmi save: expected an RS540 LIC language table")
	}
	src := o.Sections[0].Data
	off := int64(pageSize)
	var id [4]byte
	if _, err := starfile.ReadFullAt(src, id[:], off); err != nil {
		return nil, err
	}
	if id == [4]byte{0xd7, 0xe3, 0xc6, 0} {
		off += 2048
	}
	if off >= src.Size() {
		return nil, fmt.Errorf("ibmi save: missing packed language table")
	}
	file, err := ibmiimd.OpenPackedXCOFF(io.NewSectionReader(src, off, src.Size()-off), 1<<24)
	if err != nil {
		return nil, err
	}
	return linkLanguageData(file, address)
}

func linkLanguageData(file storage.Reader, address uint64) (storage.Reader, error) {
	x, err := xcoff.Open(file, 2)
	if err != nil {
		return nil, err
	}
	if len(x.Sections) != 2 || x.Sections[0].Size != 0 {
		return nil, fmt.Errorf("ibmi save: expected one initialized language section")
	}
	s := x.Sections[1]
	if s.Flags != 0x40 || s.VirtualAddress != 0 || s.Stored == nil || (s.Relocations != 1 && s.Relocations != 2) || uint64(s.Size) > math.MaxUint64-address {
		return nil, fmt.Errorf("ibmi save: unsupported language data section")
	}
	be := binary.BigEndian
	pointers := make([]byte, 8*int(s.Relocations))
	if _, err := starfile.ReadFullAt(s.Stored, pointers, 0); err != nil {
		return nil, err
	}
	for i := 0; i < int(s.Relocations); i++ {
		var r [10]byte
		if _, err := starfile.ReadFullAt(file, r[:], int64(s.RelocationOffset)+10*int64(i)); err != nil {
			return nil, err
		}
		symbol := be.Uint32(r[4:])
		// R_POS, 64 bits, against the external symbol defining the
		// start of section two. The loaded table begins with these pointers.
		if be.Uint16(r[8:]) != 0x3f00 || be.Uint32(r[:]) != uint32(i*8) || symbol >= x.Symbols {
			return nil, fmt.Errorf("ibmi save: invalid language relocation %d", i)
		}
		var sym [18]byte
		if _, err := starfile.ReadFullAt(file, sym[:], int64(x.SymbolOffset)+18*int64(symbol)); err != nil {
			return nil, err
		}
		if be.Uint32(sym[8:]) != 0 || be.Uint16(sym[12:]) != 2 || sym[16] != 2 {
			return nil, fmt.Errorf("ibmi save: unresolved language relocation symbol %d", symbol)
		}
		addend := be.Uint64(pointers[8*i:])
		if addend >= uint64(s.Size) {
			return nil, fmt.Errorf("ibmi save: language pointer outside section")
		}
		be.PutUint64(pointers[8*i:], address+addend)
	}
	start := int64(len(pointers))
	return storage.Compose(storage.Range{Source: bytes.NewReader(pointers), Length: start}, storage.Range{Source: s.Stored, Offset: start, Length: s.Stored.Size() - start})
}
