package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// RestoreBootstrapSpace constructs the complete two-page RS540 space saved
// in QFILEIN as type 19c6 or 19f4. The installer binds the space to QINSTALL
// and records its own restore TOD. Its second page is the original space data.
func (o Object) RestoreBootstrapSpace(installed, library, tod uint64) (storage.Reader, error) {
	if o.Type != 0x19c6 && o.Type != 0x19f4 {
		return nil, fmt.Errorf("ibmi save: expected an RS540 bootstrap space")
	}
	return o.restoreSpace(installed, library, 0, tod, true, 0)
}

// RestoreDataSpace binds a dense RS540 19xx single-segment space to its library
// and installed profile. Its payload is borrowed unchanged from the save stream.
func (o Object) RestoreDataSpace(installed, library, profile, tod uint64) (storage.Reader, error) {
	return o.restoreSpace(installed, library, profile, tod, false, 0)
}

// RestoreProductDefinition binds an RS540 PDO 11 definition to its destination
// library. The body repeats the qualified object name independently of the MI
// library pointer. libraryName is the ten-byte blank-padded EBCDIC qualifier.
func (o Object) RestoreProductDefinition(installed, library, profile, tod uint64, libraryName []byte) (storage.Reader, error) {
	if o.Type != 0x191b || len(o.RawName) < 10 || len(libraryName) != 10 ||
		len(bytes.TrimRight(libraryName, "\x40")) == 0 || bytes.IndexByte(libraryName, 0) >= 0 {
		return nil, fmt.Errorf("ibmi save: invalid product definition or library name")
	}
	data, err := o.RestoreDataSpace(installed, library, profile, tod)
	if err != nil {
		return nil, err
	}
	var header [0xd2]byte
	if _, err := starfile.ReadFullAt(data, header[:], pageSize+0x100); err != nil {
		return nil, err
	}
	if !bytes.Equal(header[:6], []byte{0xd7, 0xc4, 0xd6, 0x40, 0xf1, 0xf1}) ||
		!bytes.Equal(header[0xb2:0xbc], o.RawName[:10]) {
		return nil, fmt.Errorf("ibmi save: invalid PDO 11 header on %s", o.Name)
	}
	const field = pageSize + 0x1c2
	return storage.Compose(storage.Range{Source: data, Length: field},
		storage.Range{Source: bytes.NewReader(bytes.Clone(libraryName)), Length: 10},
		storage.Range{Source: data, Offset: field + 10, Length: data.Size() - field - 10})
}

// RestoreCommand reconstructs the two segments of a 1905 command. Its primary
// links to the 0028 segment at byte 512. Both segments retain the saved body.
func (o Object) RestoreCommand(installed, auxiliary, library, profile, tod uint64) (storage.Reader, storage.Reader, error) {
	if o.Type != 0x1905 || len(o.Sections) != 2 || auxiliary == 0 || auxiliary&segmentOffsetMask != 0 || auxiliary == installed {
		return nil, nil, fmt.Errorf("ibmi save: invalid command placement")
	}
	s := o.Sections[1]
	if s.LogicalSize != 2*pageSize || s.Data == nil || s.Data.Size() != 2*pageSize ||
		s.Address == 0 || s.Address&segmentOffsetMask != 0 || s.Address == o.Sections[0].Address {
		return nil, nil, fmt.Errorf("ibmi save: invalid command auxiliary section")
	}
	var h [16]byte
	if _, err := starfile.ReadFullAt(s.Data, h[:], 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint64(h[:]) != 0x00280010039000a4 || be.Uint64(h[8:]) != o.Sections[0].Address {
		return nil, nil, fmt.Errorf("ibmi save: unexpected command auxiliary header")
	}
	primary, err := o.restoreSpace(installed, library, profile, tod, false, auxiliary)
	if err != nil {
		return nil, nil, err
	}
	be.PutUint32(h[4:], 0x039800a4)
	be.PutUint64(h[8:], installed)
	data, err := storage.Compose(storage.Range{Source: bytes.NewReader(h[:]), Length: 16}, storage.Range{Source: s.Data, Offset: 16, Length: s.Data.Size() - 16})
	return primary, data, err
}

func (o Object) restoreSpace(installed, library, profile, tod uint64, bootstrap bool, commandAuxiliary uint64) (storage.Reader, error) {
	if o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) || (len(o.Sections) != 1 && commandAuxiliary == 0) || o.Type>>8 != 0x19 {
		return nil, fmt.Errorf("ibmi save: expected a single RS540 data space")
	}
	s := o.Sections[0]
	if s.LogicalSize < 2*pageSize || s.LogicalSize > 1<<24 || s.LogicalSize%pageSize != 0 || s.Data == nil || s.Data.Size() != int64(s.LogicalSize) ||
		s.Address == 0 || s.Address&segmentOffsetMask != 0 || installed == 0 || installed&segmentOffsetMask != 0 || (library == 0 && o.Type != 0x1953) || library&segmentOffsetMask != 0 || profile&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid space placement or length")
	}
	headerSize := 256
	if commandAuxiliary != 0 {
		headerSize = 520
	}
	h := make([]byte, headerSize)
	if _, err := starfile.ReadFullAt(s.Data, h[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	flags := be.Uint32(h[4:])
	normalFlags := flags &^ 0x00400000
	if commandAuxiliary != 0 {
		if flags != 0x03880090 || be.Uint64(h[512:]) != o.Sections[1].Address {
			return nil, fmt.Errorf("ibmi save: unexpected command flags or auxiliary link")
		}
		be.PutUint64(h[512:], commandAuxiliary)
	} else if normalFlags != 0x03800090 && normalFlags != 0x038000b0 && !(o.Type == 0x19d2 && flags == 0x038200b3) && !(o.Type == 0x19f9 && flags == 0x038000b3) {
		return nil, fmt.Errorf("ibmi save: unsupported space flags %#x", flags)
	}
	spaceOffset := be.Uint64(h[0x18:]) - s.Address
	inline := spaceOffset == 256 && !bootstrap && commandAuxiliary == 0 && flags == 0x03800090 && (o.Type == 0x19c1 || o.Type == 0x19da)
	if be.Uint16(h[:]) != 1 ||
		uint32(be.Uint16(h[2:]))*512 != s.LogicalSize || be.Uint16(h[34:]) != o.Type ||
		be.Uint64(h[8:]) != s.Address || (spaceOffset != pageSize && !inline) || be.Uint64(h[0x70:]) != s.Address {
		return nil, fmt.Errorf("ibmi save: unexpected data space header")
	}
	state := uint16(1 - (h[0xc8] >> 7))
	if o.Type == 0x19d2 && flags == 0x038200b3 {
		state = 1
	}
	if bootstrap {
		if o.TargetRelease != 0x4105 || s.LogicalSize != 2*pageSize ||
			(o.Type == 0x19c6 && flags != 0x038000b0) || (o.Type == 0x19f4 && flags != 0x03c00090) {
			return nil, fmt.Errorf("ibmi save: unexpected bootstrap space header")
		}
		state = 0
		if o.Type == 0x19c6 {
			state = 1
		}
		h[0xc9] |= 1
	} else {
		savedProfile := be.Uint64(h[0x58:])
		if savedProfile&segmentOffsetMask != 0 || (savedProfile == 0) != (profile == 0) {
			return nil, fmt.Errorf("ibmi save: mismatch between saved and installed profile")
		}
		be.PutUint64(h[0x58:], profile)
		clear(h[0xce:0xe0])
	}
	be.PutUint32(h[4:], normalFlags)
	be.PutUint64(h[8:], installed)
	be.PutUint64(h[0x18:], installed+pageSize)
	be.PutUint64(h[0x68:], library)
	be.PutUint64(h[0x70:], installed)
	be.PutUint64(h[0x80:], tod)
	be.PutUint16(h[0xa6:], state)
	be.PutUint16(h[0xf0:], 1)
	if inline {
		// Saved inline space starts immediately after the header. IPL restores
		// it to the next page and adds one frame to the existing allocation.
		if s.LogicalSize > 1<<24-pageSize || be.Uint32(h[0x44:]) != s.LogicalSize-256 || be.Uint32(h[0x48:]) != s.LogicalSize/512 {
			return nil, fmt.Errorf("ibmi save: inconsistent inline space geometry")
		}
		be.PutUint16(h[2:], uint16(s.LogicalSize/512+8))
		be.PutUint32(h[0x44:], s.LogicalSize)
		be.PutUint32(h[0x48:], s.LogicalSize/512+8)
		be.PutUint16(h[0xa6:], 0)
		be.PutUint64(h[0xc8:], 0xe000000004040000)
		blank := bytes.NewReader(make([]byte, pageSize))
		return storage.Compose(storage.Range{Source: bytes.NewReader(h), Length: 256},
			storage.Range{Source: blank, Length: pageSize - 256},
			storage.Range{Source: s.Data, Offset: 256, Length: s.Data.Size() - 256},
			storage.Range{Source: blank, Length: 256})
	}
	return storage.Compose(storage.Range{Source: bytes.NewReader(h[:]), Length: int64(len(h))}, storage.Range{Source: s.Data, Offset: int64(len(h)), Length: s.Data.Size() - int64(len(h))})
}

// RestoreSubsystemDescription binds the nine MI system pointers at the start
// of the RS540 subsystem description's space. The first names the description
// itself. The next eight name its 1990 configuration objects in the same library.
func (o Object) RestoreSubsystemDescription(installed, library, owner, tod uint64, targets map[uint64]uint64) (storage.Reader, error) {
	if o.Type != 0x1909 {
		return nil, fmt.Errorf("ibmi save: expected a subsystem description")
	}
	data, err := o.RestoreDataSpace(installed, library, owner, tod)
	if err != nil {
		return nil, err
	}
	var table [160]byte
	if _, err := starfile.ReadFullAt(data, table[:], pageSize); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint32(table[:]) != 16 || be.Uint32(table[4:]) != 9 || be.Uint16(table[8:]) != 10 {
		return nil, fmt.Errorf("ibmi save: unrecognized subsystem pointer table on %s", o.Name)
	}
	seen := map[uint64]bool{}
	for i := 1; i <= 9; i++ {
		p := table[i*16:]
		saved := be.Uint64(p[8:])
		dest := targets[saved&^segmentOffsetMask]
		if be.Uint64(p) != 0 || saved&segmentOffsetMask != 0x1900 || dest == 0 || dest&segmentOffsetMask != 0 || seen[dest] || i == 1 && (saved != o.Sections[0].Address+0x1900 || dest != installed) {
			return nil, fmt.Errorf("ibmi save: unresolved or invalid subsystem pointer %d on %s", i, o.Name)
		}
		seen[dest] = true
		be.PutUint64(p[8:], dest+0x1900)
	}
	return storage.Compose(storage.Range{Source: data, Length: pageSize}, storage.Range{Source: bytes.NewReader(table[:]), Length: int64(len(table))}, storage.Range{Source: data, Offset: pageSize + int64(len(table)), Length: data.Size() - pageSize - int64(len(table))})
}
