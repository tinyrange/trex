package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/auto"
	starfile "github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// The inspected 7.5 catalog begins with a 112-byte prefix followed by 151-byte
// entries. The count is a catalog-entry count, NOT a saved-object count: entries
// also describe objects without their own descriptor in this save group.
const catalogPrefixSize = 112
const catalogEntrySize = 151
const catalogEntryLimit = 4096

func catalogMetadata(body starfile.File) (map[string]any, *auto.Entry, error) {
	if body.Size() < catalogPrefixSize {
		return map[string]any{"recognized": false, "reason": "short catalog prefix"}, nil, nil
	}
	var prefix [catalogPrefixSize]byte
	if _, err := starfile.ReadFullAt(body, prefix[:], 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	// These layout discriminators share the counted record table. Their
	// generation-specific trailing attributes remain opaque.
	generation := be.Uint16(prefix[:])
	if !supportedCatalogPrefix(generation) || be.Uint16(prefix[32:]) != 0x0401 {
		return map[string]any{"recognized": false, "reason": "unsupported catalog prefix"}, nil, nil
	}
	count := int64(be.Uint32(prefix[42:]))
	meta := map[string]any{
		"recognized": true, "layout_prefix_hex": fmt.Sprintf("%04x", generation), "library": textIdentifier(prefix[2:32]),
		"library_name_hex": fmt.Sprintf("%x", prefix[2:32]),
		"library_type_hex": "0401", "entry_count": count,
		"section": 1, "offset": pageSize, "entries_offset": pageSize + catalogPrefixSize,
		"entry_size": catalogEntrySize, "remaining_attributes_decoded": false,
	}
	if count > (body.Size()-catalogPrefixSize)/catalogEntrySize {
		meta["entries_decoded"] = false
		meta["reason"] = "catalog entries exceed stored body"
		return meta, nil, nil
	}
	if count > catalogEntryLimit {
		meta["entries_decoded"] = false
		meta["reason"] = "catalog entry inspection limit"
		return meta, nil, nil
	}
	entries := make([]auto.Entry, 0, int(count))
	for i := int64(0); i < count; i++ {
		offset := int64(catalogPrefixSize) + i*catalogEntrySize
		var record [catalogEntrySize]byte
		if _, err := starfile.ReadFullAt(body, record[:], offset); err != nil {
			return nil, nil, err
		}
		typ := be.Uint16(record[30:])
		name := identifier(record[:30])
		description, err := catalogDescription(body, int64(be.Uint32(record[75:])), catalogPrefixSize+count*catalogEntrySize)
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, auto.Entry{
			Name: fmt.Sprintf("%s.type-%04x.record%d.bin", name, typ, i+1), Kind: "file",
			Reader: &starfile.Slice{Base: body, Offset: offset, Length: catalogEntrySize},
			Attributes: map[string]any{
				"record": i + 1, "section": 1, "offset": pageSize + offset,
				"name": textIdentifier(record[:30]), "raw_name_hex": fmt.Sprintf("%x", record[:30]),
				"internal_type_hex": fmt.Sprintf("%04x", typ), "external_type": externalTypes[typ],
				// This resembles an owning user profile, but that role has not
				// been independently established for all catalog entry types.
				"associated_name":              textIdentifier(record[32:62]),
				"associated_name_hex":          fmt.Sprintf("%x", record[32:62]),
				"description":                  description,
				"remaining_attributes_decoded": false,
			},
		})
	}
	meta["entries_decoded"] = true
	return meta, &auto.Entry{Name: "catalog-entries", Kind: "directory", View: auto.ViewFunc(func() ([]auto.Entry, error) { return entries, nil })}, nil
}

// The referenced attribute block starts with a counted description (0..50
// bytes). Its offset is relative to the space body, not the saved section.
// Other fields in this block are still unknown.
func catalogDescription(body starfile.File, offset, recordsEnd int64) (map[string]any, error) {
	unknown := map[string]any{"decoded": false}
	if offset < recordsEnd || offset > body.Size()-4 {
		return unknown, nil
	}
	var size [4]byte
	if _, err := starfile.ReadFullAt(body, size[:], offset); err != nil {
		return nil, err
	}
	length := int64(binary.BigEndian.Uint32(size[:]))
	if length > 50 || length > body.Size()-offset-4 {
		return unknown, nil
	}
	raw := make([]byte, int(length))
	if _, err := starfile.ReadFullAt(body, raw, offset+4); err != nil {
		return nil, err
	}
	text, err := charmap.CodePage037.NewDecoder().String(string(raw))
	if err != nil {
		return nil, err
	}
	return map[string]any{"decoded": true, "section": 1, "offset": pageSize + offset + 4, "length": length, "raw_hex": fmt.Sprintf("%x", raw), "text": text, "encoding": "IBM037 (explicit rendering, not detected CCSID)"}, nil
}

func supportedCatalogPrefix(tag uint16) bool {
	switch tag {
	case 0x0144, 0x0244, 0x0444, 0x0b44, 0x024a, 0x044a:
		return true
	default:
		return false
	}
}

// SavedProfileNames joins the RS540 catalogs with the primary headers in
// their own save group. Only exact name/type matches with a nonzero saved
// profile provide a binding. Internal companion objects can lack catalog rows.
func (a *Archive) SavedProfileNames() (map[uint64]string, error) {
	result := make(map[uint64]string)
	views := objectViews(a.Objects)
	for _, o := range a.Objects {
		if o.Release != 0x4100 || (o.TargetRelease != 0x4105 && o.TargetRelease != 0x3800) {
			return nil, fmt.Errorf("ibmi save: profile binding requires RS540 object headers")
		}
		catalog := views[o.Offset].catalog
		if catalog == nil || len(o.Sections) == 0 || o.Sections[0].Data.Size() < 0x60 {
			continue
		}
		if _, _, err := catalog.Metadata(); err != nil {
			return nil, err
		}
		rows := catalog.catalogEntries[fmt.Sprintf("%x:%04x", o.RawName, o.Type)]
		if len(rows) == 0 {
			continue
		}
		var header [0x60]byte
		if _, err := starfile.ReadFullAt(o.Sections[0].Data, header[:], 0); err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(header[34:]) != o.Type || !bytes.Equal(header[36:66], o.RawName) {
			continue
		}
		saved := binary.BigEndian.Uint64(header[0x58:])
		if saved == 0 {
			continue
		}
		if saved&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: unaligned profile on %s", o.Name)
		}
		for _, row := range rows {
			name := row["associated_name"].(string)
			if name == "" || len(name) > 10 || result[saved] != "" && result[saved] != name {
				return nil, fmt.Errorf("ibmi save: inconsistent profile name for %#x on %s", saved, o.Name)
			}
			result[saved] = name
		}
	}
	return result, nil
}

type catalogSource struct {
	library string
	savedAt uint64
	group   int
}

func (a *Archive) visitRS540Attributes(typ uint16, visit func(catalogSource, []byte, starfile.File) error) error {
	be := binary.BigEndian
	type objectKey struct {
		group int
		name  string
	}
	standalone := make(map[objectKey]bool)
	if typ == 0x1901 {
		for _, o := range a.Objects {
			if o.Type == typ {
				standalone[objectKey{o.Group, string(o.RawName)}] = true
			}
		}
	}
	for _, o := range a.Objects {
		if o.Type != 0x19db {
			continue
		}
		if o.Release != 0x4100 || len(o.Sections) != 1 {
			return fmt.Errorf("ibmi save: expected RS540 library catalog")
		}
		s := o.Sections[0]
		var prefix [catalogPrefixSize]byte
		if s.Data == nil || s.Data.Size() < pageSize+catalogPrefixSize {
			return fmt.Errorf("ibmi save: short library catalog")
		}
		if _, err := starfile.ReadFullAt(s.Data, prefix[:], pageSize); err != nil {
			return err
		}
		if !supportedCatalogPrefix(be.Uint16(prefix[:])) || be.Uint16(prefix[32:]) != 0x401 {
			return fmt.Errorf("ibmi save: unsupported RS540 catalog generation")
		}
		count := int64(be.Uint32(prefix[42:]))
		end := int64(catalogPrefixSize) + count*catalogEntrySize
		if count > catalogEntryLimit || end > s.Data.Size()-pageSize {
			return fmt.Errorf("ibmi save: invalid library catalog count")
		}
		for i := int64(0); i < count; i++ {
			var record [catalogEntrySize]byte
			if _, err := starfile.ReadFullAt(s.Data, record[:], pageSize+catalogPrefixSize+i*catalogEntrySize); err != nil {
				return err
			}
			if be.Uint16(record[30:]) != typ {
				continue
			}
			at := int64(be.Uint32(record[71:]))
			desc := int64(be.Uint32(record[75:]))
			// A device file saved as its own 1901 object has no inline description.
			if at == 0 && standalone[objectKey{o.Group, string(record[:30])}] {
				continue
			}
			if at < end || desc < at || desc > s.Data.Size()-pageSize {
				return fmt.Errorf("ibmi save: attributes exceed RS540 catalog")
			}
			attr := &starfile.Slice{Base: s.Data, Offset: pageSize + at, Length: desc - at}
			if err := visit(catalogSource{textIdentifier(prefix[2:32]), be.Uint64(prefix[34:]), o.Group}, record[:], attr); err != nil {
				return err
			}
		}
	}
	return nil
}
