package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"

	starfile "github.com/tinyrange/trex/storage/star"
)

// LibraryDescriptionSlots reads the short, single-slot object descriptions in
// a V5R4 0144, 0244 or 0444 distribution catalog. Each slot includes the service data used
// by DSPOBJD and CHKPRDOPT. Library indexes assign the destination slot numbers.
func (a *Archive) LibraryDescriptionSlots() ([][]byte, error) {
	return a.libraryDescriptions(false)
}

func (a *Archive) libraryDescriptions(references bool) ([][]byte, error) {
	var slots [][]byte
	for _, o := range a.Objects {
		if o.Type != 0x19db {
			continue
		}
		if o.Release != 0x4100 || len(o.Sections) != 1 || o.Sections[0].Data == nil {
			return nil, fmt.Errorf("ibmi save: expected RS540 object-description catalog")
		}
		f := o.Sections[0].Data
		var prefix [catalogPrefixSize]byte
		if _, err := starfile.ReadFullAt(f, prefix[:], pageSize); err != nil {
			return nil, err
		}
		be := binary.BigEndian
		count := int64(be.Uint32(prefix[42:]))
		end := int64(pageSize+catalogPrefixSize) + count*catalogEntrySize
		generation := be.Uint16(prefix[:])
		if (generation != 0x0144 && generation != 0x0244 && generation != 0x0444) || be.Uint16(prefix[32:]) != 0x401 || count > catalogEntryLimit || end > f.Size() {
			return nil, fmt.Errorf("ibmi save: invalid RS540 distribution description table")
		}
		table := make([]byte, count*catalogEntrySize)
		if _, err := starfile.ReadFullAt(f, table, pageSize+catalogPrefixSize); err != nil {
			return nil, err
		}
		// Attributes and descriptions share the trailing pool. A bad length
		// in one entry must not consume a subsequent entry's fields.
		bounds := []int64{f.Size()}
		for i := 0; i < len(table); i += catalogEntrySize {
			for _, j := range []int{71, 75} {
				if v := be.Uint32(table[i+j:]); v != 0 {
					p := int64(v) + pageSize
					if p < end || p > f.Size() {
						return nil, fmt.Errorf("ibmi save: misplaced library attribute at %#x", p)
					}
					bounds = append(bounds, p)
				}
			}
		}
		slices.Sort(bounds)
		for i := 0; i < len(table); i += catalogEntrySize {
			entry := table[i : i+catalogEntrySize]
			off := int64(be.Uint32(entry[75:]))
			// Internal save data and QSYS translation tables have no entry
			// in the installed library description index.
			typ := be.Uint16(entry[30:])
			if off == 0 || typ == 0x19ee || typ == 0x19fb {
				continue
			}
			if len(bytes.Trim(entry[10:30], "\x40")) != 0 {
				return nil, fmt.Errorf("ibmi save: invalid compact description for %s", identifier(entry[:30]))
			}
			at := pageSize + off
			next := sort.Search(len(bounds), func(i int) bool { return bounds[i] > at })
			if next == len(bounds) {
				return nil, fmt.Errorf("ibmi save: missing object description at %#x", at)
			}
			fields := &starfile.Slice{Base: f, Offset: at, Length: bounds[next] - at}
			slot, err := descriptionSlot(fields, 0, entry, references)
			if err != nil {
				return nil, fmt.Errorf("ibmi save: description for %s: %w", identifier(entry[:30]), err)
			}
			slots = append(slots, slot)
		}
	}
	return slots, nil
}

func descriptionSlot(f starfile.File, at int64, entry []byte, references bool) ([]byte, error) {
	be := binary.BigEndian
	slot := make([]byte, 512)
	be.PutUint32(slot, 0xffffffff)
	copy(slot[4:6], entry[30:32])
	copy(slot[6:16], entry[:10])
	be.PutUint32(slot[16:], 1)
	// Saved fields have 32-bit lengths. The service and reference blocks
	// retain that width in the installed descriptions. Offset
	// 0x5e in the destination describes a save/restore event on that system.
	for _, field := range []struct{ off, width, max int }{
		{0x2a, 2, 50}, {0x100, 4, 168}, {0x1ac, 2, 26},
		{-1, 0, 0}, {0x14, 2, 20}, {0x1c8, 2, 46},
	} {
		var size [4]byte
		if _, err := starfile.ReadFullAt(f, size[:], at); err != nil {
			return nil, err
		}
		n := int64(be.Uint32(size[:]))
		at += 4
		if n > f.Size()-at {
			return nil, fmt.Errorf("truncated field at %#x", at-4)
		}
		if field.off < 0 {
			if references {
				if n > (32740-1)*508+4 {
					return nil, fmt.Errorf("ibmi save: references exceed library description capacity")
				}
				be.PutUint32(slot[0x1f8:], uint32(n))
				// The first four bytes fit in the head. Each continuation
				// has a four-byte marker and 508 bytes of reference data.
				left := n
				for pos := 0x1fc; ; pos = len(slot) - 508 {
					out := slot[pos:]
					for i := range out {
						out[i] = 0x40
					}
					part := min(int64(len(out)), left)
					if _, err := starfile.ReadFullAt(f, out[:part], at+n-left); err != nil {
						return nil, err
					}
					left -= part
					if left == 0 {
						break
					}
					slot = append(slot, make([]byte, 512)...)
					be.PutUint32(slot[len(slot)-512:], 0xfffffffe)
				}
				be.PutUint32(slot[16:], uint32(len(slot)/512))
			}
			at += n
			continue
		}
		if n > int64(field.max) {
			return nil, fmt.Errorf("field at %#x exceeds short description", at-4)
		}
		if field.width == 4 {
			be.PutUint32(slot[field.off:], uint32(n))
		} else {
			be.PutUint16(slot[field.off:], uint16(n))
		}
		data := slot[field.off+field.width:][:n]
		if _, err := starfile.ReadFullAt(f, data, at); err != nil {
			return nil, err
		}
		at += n
	}
	return slot, nil
}
