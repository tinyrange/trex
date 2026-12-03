package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// relocateShortIndex binds the 0401 MACHINDX control. Its tree pages
// contain segment-relative offsets and may include arbitrary user keys.
func relocateShortIndex(machine []byte, source, dest, size uint64) error {
	be := binary.BigEndian
	if len(machine) < 0x2c8 || be.Uint64(machine) != 0xeaea0401 || be.Uint64(machine[8:]) != 0xd4c1c3c8c9d5c4e7 || be.Uint64(machine[0x2c0:]) != source {
		return fmt.Errorf("ibmi save: invalid format-0401 index control")
	}
	be.PutUint64(machine[0x2c0:], dest)
	return relocateIndexTree(machine, source, dest, size)
}

func relocateIndexTree(machine []byte, source, dest, size uint64) error {
	be := binary.BigEndian
	for _, off := range []int{0x80, 0xa8, 0xb8} {
		if ptr := be.Uint64(machine[off:]); ptr != 0 {
			delta := ptr - source
			if delta > size || (delta == size && off != 0xa8) {
				return fmt.Errorf("ibmi save: index pointer outside segment at %#x", off)
			}
			be.PutUint64(machine[off:], dest+delta)
		}
	}
	clear(machine[0xc8:0xd0])
	return nil
}

// RestoreIndex restores an RS540 two-segment message file or index. The 0401
// MACHINDX stores segment-relative nodes behind its relocated control block.
func (o Object) RestoreIndex(installed, auxiliary, library, profile, tod uint64) (storage.Reader, storage.Reader, error) {
	if o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) ||
		(o.Type != 0x0e03 && o.Type != 0x0e08 && o.Type != 0x0e09 && o.Type != 0x0e0a && o.Type != 0x0e10 && o.Type != 0x0ed2) || len(o.Sections) != 2 {
		return nil, nil, fmt.Errorf("ibmi save: expected an RS540 two-segment index")
	}
	if installed == 0 || auxiliary == 0 || library == 0 || installed == auxiliary || (installed|auxiliary|library|profile)&segmentOffsetMask != 0 {
		return nil, nil, fmt.Errorf("ibmi save: invalid index placement")
	}
	p, a := o.Sections[0], o.Sections[1]
	be := binary.BigEndian
	headers := [2][]byte{make([]byte, 0x6c8), make([]byte, 32)}
	for i, s := range o.Sections {
		if s.Address == 0 || s.Address&segmentOffsetMask != 0 || s.LogicalSize < 2*pageSize || s.LogicalSize > 1<<24 || s.LogicalSize%pageSize != 0 ||
			s.Data == nil || s.Data.Size() != int64(s.LogicalSize) {
			return nil, nil, fmt.Errorf("ibmi save: invalid index section %d", i)
		}
		h := headers[i]
		if _, err := starfile.ReadFullAt(s.Data, h, 0); err != nil {
			return nil, nil, err
		}
		if be.Uint16(h) != uint16(i+1) || uint32(be.Uint16(h[2:]))*512 != s.LogicalSize ||
			be.Uint64(h[8:]) != p.Address || be.Uint64(h[24:]) != a.Address+pageSize || a.Address == p.Address {
			return nil, nil, fmt.Errorf("ibmi save: inconsistent index section %d header", i)
		}
		be.PutUint64(h[8:], installed)
		be.PutUint64(h[24:], auxiliary+pageSize)
	}
	h := headers[0]
	// The SQCCSID indexes are saved in their distribution state. Restore
	// gives them the same primary and associated-space flags as 0e08/0e09.
	if o.Type == 0x0ed2 {
		if be.Uint32(h[4:]) != 0x03d000b4 || be.Uint32(headers[1][4:]) != 0x03800090 {
			return nil, nil, fmt.Errorf("ibmi save: unrecognized 0ed2 index headers")
		}
		be.PutUint32(h[4:], 0x039000b2)
		be.PutUint32(headers[1][4:], 0x03800092)
	}
	// Language message files have either a distribution header pair or an
	// already materialized, marked associated space (QCPFMSG).
	auxFlags := uint32(0x03800092)
	if o.Type == 0x0e03 || o.Type == 0x0e0a || o.Type == 0x0e10 {
		switch {
		case be.Uint32(h[4:]) == 0x039000b4 && be.Uint32(headers[1][4:]) == 0x03800090:
			be.PutUint32(h[4:], 0x039000b2)
			be.PutUint32(headers[1][4:], auxFlags)
		case o.Type == 0x0e10 && be.Uint32(h[4:]) == 0x039000b4 && be.Uint32(headers[1][4:]) == 0x038000b0:
			be.PutUint32(h[4:], 0x039000b2)
			auxFlags = 0x038000b2
			be.PutUint32(headers[1][4:], auxFlags)
		case be.Uint32(h[4:]) == 0x039000b2 && be.Uint32(headers[1][4:]) == 0x038000b2:
			auxFlags = 0x038000b2
		default:
			return nil, nil, fmt.Errorf("ibmi save: unrecognized message file headers")
		}
	}
	if be.Uint32(h[4:]) != 0x039000b2 || be.Uint32(headers[1][4:]) != auxFlags ||
		be.Uint16(h[34:]) != o.Type || be.Uint64(h[0x70:]) != p.Address || be.Uint64(h[0x120:]) != p.Address+0x400 ||
		be.Uint64(h[0x408:]) != 0xd4c1c3c8c9d5c4e7 {
		return nil, nil, fmt.Errorf("ibmi save: unrecognized index control block")
	}
	wide := o.Type == 0x0e10
	if wide {
		if p.LogicalSize != 5*pageSize || be.Uint64(h[0x400:]) != 0xf9f90402 ||
			be.Uint64(h[0x418:]) != 0 || be.Uint64(h[0x480:]) != p.Address+2*pageSize ||
			be.Uint64(h[0x4d0:]) != p.Address+4*pageSize || be.Uint64(h[0x4d8:]) != 1 {
			return nil, nil, fmt.Errorf("ibmi save: expected empty five-page validation list")
		}
	} else if be.Uint64(h[0x400:]) != 0xeaea0401 || be.Uint64(h[0x6c0:]) != p.Address {
		return nil, nil, fmt.Errorf("ibmi save: unexpected format-0401 index bindings")
	}
	savedProfile := be.Uint64(h[0x58:])
	if savedProfile&segmentOffsetMask != 0 || (savedProfile == 0) != (profile == 0) {
		return nil, nil, fmt.Errorf("ibmi save: unresolved index owner")
	}
	be.PutUint64(h[0x58:], profile)
	be.PutUint64(h[0x68:], library)
	be.PutUint64(h[0x70:], installed)
	be.PutUint64(h[0x80:], tod)
	be.PutUint16(h[0xa6:], uint16(1-(h[0xc8]>>7)))
	clear(h[0xce:0xe0])
	be.PutUint16(h[0xf0:], 1)
	be.PutUint64(h[0x120:], installed+0x400)
	be.PutUint64(h[0x428:], 1)
	var err error
	if wide {
		err = relocateIndexTree(h[0x400:], p.Address, installed, uint64(p.LogicalSize))
	} else {
		err = relocateShortIndex(h[0x400:], p.Address, installed, uint64(p.LogicalSize))
	}
	if err != nil {
		return nil, nil, err
	}
	if o.Type == 0x0e03 {
		be.PutUint16(h[0xa6:], 1)
		// Reset the access counters associated with the temporary segment.
		clear(h[0x4d0:0x4dc])
	}
	if wide {
		be.PutUint64(h[0x4d0:], installed+4*pageSize)
		h[0xc9] |= 1
	}
	var parts [2]storage.Reader
	for i, s := range o.Sections {
		n := int64(len(headers[i]))
		part, err := storage.Compose(storage.Range{Source: bytes.NewReader(headers[i]), Length: n}, storage.Range{Source: s.Data, Offset: n, Length: s.Data.Size() - n})
		if err != nil {
			return nil, nil, err
		}
		parts[i] = part
	}
	if wide {
		var entry [8]byte
		off := int64(4 * pageSize)
		if _, err := starfile.ReadFullAt(p.Data, entry[:], off); err != nil {
			return nil, nil, err
		}
		if be.Uint64(entry[:]) != p.Address|0x1a {
			return nil, nil, fmt.Errorf("ibmi save: invalid validation list segment table")
		}
		be.PutUint64(entry[:], installed|1)
		main, err := storage.Compose(storage.Range{Source: parts[0], Length: off},
			storage.Range{Source: bytes.NewReader(entry[:]), Length: 8},
			storage.Range{Source: parts[0], Offset: off + 8, Length: parts[0].Size() - off - 8})
		if err != nil {
			return nil, nil, err
		}
		parts[0] = main
	}
	return parts[0], parts[1], nil
}
