package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/binary/ibmidasd"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// installedFixIndex selects the fixes for the product loads installed in
// this library. A saved distribution index may include other options.
// A nonzero locator at row byte 93 addresses a counted heap record.
func (o Object) installedFixIndex(product []byte, loads [][]byte, address, space, owner, tod uint64) (storage.Reader, storage.Reader, error) {
	if o.Type != 0xe91 || o.Release != 0x4100 || len(o.Sections) != 2 || len(product) != 7 || len(loads) == 0 {
		return nil, nil, fmt.Errorf("ibmi save: expected a library PTF index and product loads")
	}
	p, a := o.Sections[0], o.Sections[1]
	be := binary.BigEndian
	for _, s := range []Section{p, a} {
		if s.Data == nil || s.Address == 0 || s.Address&segmentOffsetMask != 0 || s.LogicalSize < 2*pageSize || s.LogicalSize > 1<<24 || s.Data.Size() != int64(s.LogicalSize) {
			return nil, nil, fmt.Errorf("ibmi save: incomplete fix index section")
		}
	}
	primary, err := starfile.ReadAll(p.Data)
	if err != nil {
		return nil, nil, err
	}
	aux, err := starfile.ReadAll(a.Data)
	if err != nil {
		return nil, nil, err
	}
	if p.Address == a.Address || be.Uint16(primary) != 1 || be.Uint16(primary[34:]) != o.Type || be.Uint16(aux) != 2 ||
		be.Uint64(primary[8:]) != p.Address || be.Uint64(aux[8:]) != p.Address || be.Uint64(primary[24:]) != a.Address+pageSize || be.Uint64(aux[24:]) != a.Address+pageSize ||
		be.Uint64(primary[0x100:]) != 0x24000068001e0000 || be.Uint64(primary[0x120:]) != p.Address+0x400 {
		return nil, nil, fmt.Errorf("ibmi save: inconsistent fix index headers")
	}
	rows, err := ibmidasd.FixedIndexRows(primary, p.Address, 0x400, 104)
	if err != nil {
		return nil, nil, err
	}
	heap := aux[pageSize:]
	if be.Uint32(heap) != 48 {
		return nil, nil, fmt.Errorf("ibmi save: unknown fix heap control")
	}
	seen := map[string]bool{}
	var fixes []ibmidasd.FixRecord
	for _, load := range loads {
		if len(load) != 18 || seen[string(load)] {
			return nil, nil, fmt.Errorf("ibmi save: invalid or repeated product load")
		}
		seen[string(load)] = true
		for _, r := range rows {
			if !bytes.Equal(r[:7], product) || !bytes.Equal(r[33:51], load) {
				continue
			}
			fix := ibmidasd.FixRecord{Row: r}
			if pos := int(be.Uint32(r[93:])); pos != 0 {
				if pos < 0x73 || pos > len(heap)-19 || heap[pos-9] != 0xc1 {
					return nil, nil, fmt.Errorf("ibmi save: invalid PTF definition offset")
				}
				size, capacity := int(be.Uint32(heap[pos:])), int(be.Uint32(heap[pos-8:]))
				if size < 19 || capacity < 9+size || capacity > len(heap)-(pos-9) || heap[pos+4] != 0xd7 || !bytes.Equal(heap[pos+5:pos+19], r[:14]) {
					return nil, nil, fmt.Errorf("ibmi save: inconsistent PTF definition for %s", identifier(r[7:14]))
				}
				fix.Definition = heap[pos : pos+size]
			}
			fixes = append(fixes, fix)
		}
	}
	return ibmidasd.LibraryFixIndex(o.RawName, heap[8:18], address, space, owner, tod, fixes)
}
