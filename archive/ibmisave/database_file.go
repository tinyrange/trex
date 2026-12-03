package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// DatabaseFile holds the saved file description and the record formats used to
// construct its 1951 objects. Member data is stored separately in the save group.
type DatabaseFile struct {
	Name, Owner, Library string
	Group                int
	SavedAt              uint64
	RawName              []byte
	Public               uint16
	Description          star.File
	logicalAttributes    star.File
	savedTriggers        *Object
	Formats              []RecordFormat
	Members              []DatabaseMember
	standalone           bool
	ownerRights          uint16
}

type RecordFormat struct {
	Name string
	Data star.File
}

// DatabaseMember describes the inline RS540 catalog entry. Its descriptor
// is the saved 0d50 identity, separate from the 0b90 record-storage object.
type DatabaseMember struct {
	Name           string
	Descriptor     uint64
	Attributes     star.File
	storage, index *Object
	indexOmitted   bool
	CheckStorage   uint64 // saved 0020 check evaluator, if present
}

func (a *Archive) DatabaseFiles() ([]DatabaseFile, error) {
	var files []DatabaseFile
	type memberKey struct {
		group int
		kind  uint16
		name  string
	}
	type segmentKey struct {
		group   int
		address uint64
	}
	triggerSpaces := make(map[segmentKey]*Object)
	objects := make(map[memberKey]*Object)
	for i := range a.Objects {
		o := &a.Objects[i]
		if o.Type == 0x1960 && len(o.Sections) == 1 {
			key := segmentKey{o.Group, o.Sections[0].Address}
			if _, ok := triggerSpaces[key]; ok {
				return nil, fmt.Errorf("ibmi save: duplicate trigger space address")
			}
			triggerSpaces[key] = o
		}
		if (o.Type != 0x0b90 && o.Type != 0x0c90) || len(o.RawName) != 30 {
			continue
		}
		k := memberKey{o.Group, o.Type, string(o.RawName)}
		if _, ok := objects[k]; ok {
			objects[k] = nil
		} else {
			objects[k] = o
		}
	}
	err := a.visitRS540Attributes(0x1901, func(source catalogSource, record []byte, attr star.File) error {
		file, err := databaseFileAttributes(attr)
		if err != nil {
			return fmt.Errorf("ibmi save: database file %s/%s: %w", source.library, identifier(record[:30]), err)
		}
		if file != nil {
			file.Name, file.Owner, file.Library = identifier(record[:30]), textIdentifier(record[32:62]), source.library
			file.Group, file.SavedAt = source.group, source.savedAt
			file.RawName = append([]byte(nil), record[:30]...)
			if len(triggerSpaces) > 0 && file.Description.Size() >= 0x180 {
				var raw [8]byte
				if _, err := star.ReadFullAt(file.Description, raw[:], 0x178); err != nil {
					return err
				}
				ptr := binary.BigEndian.Uint64(raw[:])
				if ptr&segmentOffsetMask == 0x1900 {
					file.savedTriggers = triggerSpaces[segmentKey{source.group, ptr &^ segmentOffsetMask}]
				}
			}
			for i := range file.Members {
				m := &file.Members[i]
				name := bytes.Repeat([]byte{0x40}, 30)
				copy(name, file.RawName[:10])
				if _, err := star.ReadFullAt(m.Attributes, name[10:20], 4); err != nil {
					return err
				}
				m.storage = objects[memberKey{source.group, 0xb90, string(name)}]
				if m.storage != nil && len(m.storage.Sections) > 0 {
					primary := m.storage.Sections[0].Data
					if primary != nil && primary.Size() >= 0x190 {
						var ptr [8]byte
						if _, err := star.ReadFullAt(primary, ptr[:], 0x188); err != nil {
							return err
						}
						m.CheckStorage = binary.BigEndian.Uint64(ptr[:])
					}
				}
				var present bool
				m.index, present = objects[memberKey{source.group, 0xc90, string(name)}]
				m.indexOmitted = !present
			}
			files = append(files, *file)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func databaseFileAttributes(attr star.File) (*DatabaseFile, error) {
	var prefix [32]byte
	if attr.Size() < int64(len(prefix)) {
		return nil, nil
	}
	if _, err := star.ReadFullAt(attr, prefix[:], 0); err != nil {
		return nil, err
	}
	// Device files use a different save representation in the same catalog.
	if prefix[29] != 0x9c {
		return nil, nil
	}
	be := binary.BigEndian
	var header [8]byte
	if _, err := star.ReadFullAt(attr, header[:], 64); err != nil {
		return nil, err
	}
	if header[0]&0xc0 != 0xc0 {
		return nil, fmt.Errorf("unrecognized database file description")
	}
	size := int64(be.Uint32(header[2:]))
	formatStart := int64(be.Uint32(prefix[16:])) + 48
	formatEnd := int64(be.Uint32(prefix[20:])) + 16
	attrEnd := int64(be.Uint32(prefix[4:])) + 16
	count := int64(be.Uint32(prefix[24:]))
	if size < 8 || size+80 != formatStart || formatStart > formatEnd || formatEnd > attrEnd || attrEnd > attr.Size() || count > (formatEnd-formatStart)/64 {
		return nil, fmt.Errorf("inconsistent description or format table bounds")
	}
	f := &DatabaseFile{standalone: be.Uint32(prefix[:]) == 0 && formatEnd == attrEnd && attrEnd == attr.Size(), Public: be.Uint16(prefix[30:]), ownerRights: be.Uint16(prefix[28:]) &^ 0x0080, Description: &star.Slice{Base: attr, Offset: 64, Length: size}}
	at := formatStart
	for i := int64(0); i < count; i++ {
		var entry [64]byte
		if at > formatEnd-int64(len(entry)) {
			return nil, fmt.Errorf("truncated record format %d", i+1)
		}
		if _, err := star.ReadFullAt(attr, entry[:], at); err != nil {
			return nil, err
		}
		length := int64(be.Uint32(entry[46:]))
		if length < 64 || length > formatEnd-at {
			return nil, fmt.Errorf("invalid length for record format %d", i+1)
		}
		f.Formats = append(f.Formats, RecordFormat{Name: textIdentifier(entry[52:62]), Data: &star.Slice{Base: attr, Offset: at, Length: length}})
		// Each format advances to the next 16-byte boundary. An aligned
		// format occupies another 16 bytes before the following entry.
		at += (length + 16) &^ 15
	}
	if at != formatEnd {
		return nil, fmt.Errorf("record formats do not fill their declared span")
	}
	if header[0]&0xe0 == 0xe0 && at < attrEnd {
		f.logicalAttributes = &star.Slice{Base: attr, Offset: at, Length: attrEnd - at}
	}
	// The leading attribute count also covers non-member attributes. The
	// member list ends when the following attribute has another layout.
	for at+4 <= attrEnd {
		var entry [128]byte
		if _, err := star.ReadFullAt(attr, entry[:4], at); err != nil {
			return nil, err
		}
		n := int64(be.Uint32(entry[:4]))
		if n != 0xb2 && n != 0xca {
			break
		}
		span := (n + 31) &^ 15
		if span > attrEnd-at {
			return nil, fmt.Errorf("truncated RS540 member attributes")
		}
		if _, err := star.ReadFullAt(attr, entry[:], at); err != nil {
			return nil, err
		}
		descriptor := be.Uint64(entry[120:])
		if descriptor&segmentOffsetMask != 0x0d10 || descriptor <= segmentOffsetMask {
			return nil, fmt.Errorf("invalid saved member descriptor")
		}
		f.Members = append(f.Members, DatabaseMember{
			Name: textIdentifier(entry[4:14]), Descriptor: descriptor &^ segmentOffsetMask,
			Attributes: &star.Slice{Base: attr, Offset: at, Length: n + 16},
		})
		at += span
	}
	return f, nil
}

// RestoreEmptyPhysical builds an empty physical file and its independent
// record format. The RS540 file description contains the placement and size
// of the access-method field table, but not the installed table itself.
func (f DatabaseFile) RestoreEmptyPhysical(address, format, library, owner, formatOwner, tod uint64, privateGrant bool) ([]byte, []byte, error) {
	return f.RestoreEmptyPhysicalWithCCSID(address, format, library, owner, formatOwner, tod, privateGrant, 0)
}

// RestoreEmptyPhysicalWithCCSID supplies the install job's default CCSID for
// a saved format that requests character-field conversion. Zero retains the
// saved character encoding.
func (f DatabaseFile) RestoreEmptyPhysicalWithCCSID(address, format, library, owner, formatOwner, tod uint64, privateGrant bool, ccsid uint16) ([]byte, []byte, error) {
	return f.restorePhysical(address, format, library, owner, formatOwner, tod, physicalRestoreOptions{privateGrant: privateGrant, ccsid: ccsid})
}

// sqlConstraintKinds reads the ordered entries of a saved QDBFCS constraint group.
func sqlConstraintKinds(group []byte) ([]uint16, error) {
	be := binary.BigEndian
	if len(group) < 0x80 || be.Uint32(group[20:]) != 0x80 || int(be.Uint32(group[24:])) != len(group) {
		return nil, fmt.Errorf("ibmi save: invalid SQL constraint group")
	}
	count := int(be.Uint32(group[16:]))
	if count <= 0 || count > (len(group)-0x80)/16 {
		return nil, fmt.Errorf("ibmi save: invalid SQL constraint count")
	}
	kinds := make([]uint16, 0, count)
	off := 0x80
	for range count {
		if len(group)-off < 16 {
			return nil, fmt.Errorf("ibmi save: truncated SQL constraint")
		}
		n := int(be.Uint32(group[off:]))
		if n < 16 || n&15 != 0 || n > len(group)-off {
			return nil, fmt.Errorf("ibmi save: invalid SQL constraint length")
		}
		kinds = append(kinds, be.Uint16(group[off+4:]))
		off += n
	}
	if off != len(group) {
		return nil, fmt.Errorf("ibmi save: trailing SQL constraint data")
	}
	return kinds, nil
}

// SQL catalog objects can carry a CCSID-qualified identifier immediately
// after the saved core. The installed offset follows the compiled key list.
func catalogIdentifier(desc []byte, core int) []byte {
	if core < 0x420 || core > len(desc) || len(desc)-core < 1 {
		return nil
	}
	be := binary.BigEndian
	ref := desc[core-0x20 : core]
	n := int(be.Uint32(ref[4:]))
	if int(be.Uint32(ref)) != core || n < 1 || n > 128 || (n+15)&^15 > len(desc)-core || be.Uint16(ref[8:]) != 37 {
		return nil
	}
	return desc[core : core+n]
}

// A DDS alternate collating sequence follows the fixed key entries. Its
// translation bytes, system sort-sequence reference and name survive restore.
func hasKeyTranslation(desc []byte, keys int) bool {
	be := binary.BigEndian
	start := 0x360 + 16*keys
	return keys > 0 && len(desc) == start+0x170+0xc0 && desc[12]&0x40 != 0 &&
		be.Uint32(desc[0x158:]) == uint32(start) && be.Uint32(desc[0x14c:]) == uint32(start+0x170) &&
		be.Uint64(desc[0x118:]) == 0x11001900
}

type physicalRestoreOptions struct {
	privateGrant      bool
	ccsid             uint16
	userLibrary       bool
	memberDescriptors []uint64
	dataDirectory     uint64
	formatDirectory   uint64
	constraintSpace   uint64
	triggerSpace      uint64
	constraint        *[]byte
}

func (f DatabaseFile) restorePhysical(address, format, library, owner, formatOwner, tod uint64, options physicalRestoreOptions) ([]byte, []byte, error) {
	members := options.memberDescriptors
	if f.standalone != (len(members) == 0) || len(members) != len(f.Members) || f.Description == nil || len(f.Formats) != 1 || f.Description.Size() < 0x420 || f.Description.Size() > 1<<20 {
		return nil, nil, nil
	}
	be := binary.BigEndian
	desc, err := star.ReadAll(f.Description)
	if err != nil {
		return nil, nil, err
	}
	// A SQL file can have a counted long name after its saved description.
	// The installed file places the name after its compiled field tables.
	var longName, identifier, constraints []byte
	core := int(be.Uint32(desc[0xac:]))
	if core != len(desc) {
		if core < 0x420 || core > len(desc)-16 || int(be.Uint32(desc[2:])) != len(desc) {
			return nil, nil, nil
		}
		tail := core
		identifier = catalogIdentifier(desc, core)
		if identifier != nil {
			tail += (len(identifier) + 15) &^ 15
			if be.Uint32(desc[core-0x16:]) != 0 {
				return nil, nil, nil
			}
		}
		if be.Uint32(desc[core-0x16:]) != 0 {
			if int(be.Uint32(desc[core-0x16:])) != core || be.Uint16(desc[core-0x12:]) != 1 {
				return nil, nil, nil
			}
			n := int(be.Uint16(desc[core:]))
			if n != 16+int(desc[core+4]) || n == 16 || (n+15)&^15 > len(desc)-core {
				return nil, nil, nil
			}
			longName = desc[core : core+n]
			tail += (n + 15) &^ 15
		}
		if tail < len(desc) {
			if options.constraintSpace == 0 || options.constraint == nil {
				return nil, nil, nil
			}
			constraints = desc[tail:]
			// QDBFCS starts with an unbound pointer to the physical file.
			// The next four words count and locate the constraint definitions,
			// their total size, and the installed segment capacity.
			if len(constraints) < 0x80 || be.Uint64(constraints[8:]) != 0 ||
				be.Uint32(constraints[16:]) == 0 || be.Uint32(constraints[20:]) != 0x80 ||
				int(be.Uint32(constraints[24:])) != len(constraints) || int(be.Uint32(desc[0xc5:])) != tail ||
				be.Uint64(desc[core-0xb8:])&segmentOffsetMask != 0x1900 {
				return nil, nil, nil
			}
			if _, err := sqlConstraintKinds(constraints); err != nil {
				return nil, nil, err
			}
			if keys := be.Uint16(desc[8:]); keys == 0 {
				// Unkeyed SQL files retain their compiled end offset, including
				// the optional identifier following the field table.
				if be.Uint32(desc[14:]) != 0 || be.Uint32(desc[18:]) != 0 || be.Uint32(desc[core-0x51:]) != 0 {
					return nil, nil, nil
				}
			} else {
				keySize := uint32(2 + 4*int(keys))
				savedSize := be.Uint32(desc[18:])
				if (savedSize != 16 && savedSize != keySize) || savedSize != be.Uint32(desc[core-0x51:]) {
					return nil, nil, nil
				}
				be.PutUint32(desc[18:], keySize)
				be.PutUint32(desc[core-0x51:], keySize)
				// The media entry includes padding after the key list. Long names
				// follow the installed key list at the next aligned offset.
				end := be.Uint32(desc[14:]) + keySize
				if len(longName) > 0 {
					end = (end+15)&^15 + uint32(len(longName))
				}
				if identifier != nil {
					end += uint32(len(identifier))
				}
				be.PutUint32(desc[0x15c:], end)
			}
			clear(desc[0x8b:0xa9])
			clear(desc[0xc5:0xc9])
			be.PutUint64(desc[core-0xb8:], options.constraintSpace+0x1900)
		}
		desc = desc[:core:core]
		be.PutUint32(desc[2:], uint32(core))
	}
	if (options.constraintSpace != 0) != (len(constraints) != 0) {
		return nil, nil, nil
	}
	if len(members) != 0 {
		// The file records the first and last members. Each 0d50
		// descriptor contains the links to its neighbours.
		if be.Uint64(desc[0xe8:]) != f.Members[0].Descriptor|0xd10 ||
			be.Uint64(desc[0xf8:]) != f.Members[len(members)-1].Descriptor|0xd10 {
			return nil, nil, fmt.Errorf("ibmi save: catalog members disagree with file endpoints")
		}
		used := map[uint64]bool{address: true, format: true, library: true, owner: true, formatOwner: true}
		for _, member := range members {
			if member == 0 || member&segmentOffsetMask != 0 || used[member] {
				return nil, nil, fmt.Errorf("ibmi save: invalid installed member descriptor")
			}
			used[member] = true
		}
		be.PutUint64(desc[0xe8:], members[0]|0xd10)
		be.PutUint64(desc[0xf8:], members[len(members)-1]|0xd10)
	}
	if options.dataDirectory != 0 || options.formatDirectory != 0 || options.constraintSpace != 0 || options.triggerSpace != 0 {
		used := map[uint64]bool{address: true, format: true, library: true, owner: true, formatOwner: true}
		for _, member := range members {
			used[member] = true
		}
		for _, dir := range []uint64{options.dataDirectory, options.formatDirectory, options.constraintSpace, options.triggerSpace} {
			if dir == 0 {
				continue
			}
			if dir&segmentOffsetMask != 0 || used[dir] {
				return nil, nil, fmt.Errorf("ibmi save: invalid database sharing directory placement")
			}
			used[dir] = true
		}
	}
	if options.dataDirectory != 0 {
		if ptr := be.Uint64(desc[0x118:]); !(identifier != nil && ptr == 0) && (ptr <= segmentOffsetMask || ptr&segmentOffsetMask != 0x1900) {
			return nil, nil, nil
		}
		be.PutUint64(desc[0x118:], options.dataDirectory+0x1900)
	}
	if identifier != nil || f.savedTriggers != nil {
		trigger := be.Uint64(desc[0x178:])
		if (trigger == 0) != (options.triggerSpace == 0) || (trigger != 0 && trigger&segmentOffsetMask != 0x1900) {
			return nil, nil, nil
		}
		if trigger != 0 {
			be.PutUint64(desc[0x178:], options.triggerSpace+0x1900)
		}
	} else if options.triggerSpace != 0 {
		return nil, nil, nil
	}
	hadPrefetch := len(members) != 0 && desc[0xc0]&0x20 != 0
	if hadPrefetch {
		desc[0xc0] &^= 0x20
	}
	kind := (be.Uint16(desc) &^ 0x0080) | 0x40
	// The c06a and c26a forms retain their low attribute bit in the file
	// body. Empty files and shared populated files use the same field table.
	if kind == 0xc06a || kind == 0xc26a {
		kind &^= 2
	}
	keyCount := int(be.Uint16(desc[8:]))
	// The unkeyed source physical file (c868) has the same compiled field
	// table as an unkeyed data file. Keep its source attribute in the body.
	keyed := kind == 0xc268 || kind == 0xc260
	if (kind != 0xc068 && !keyed && kind != 0xc868) || keyed != (keyCount != 0) || len(desc) < 0x420+keyCount*16 ||
		(options.dataDirectory == 0 && be.Uint64(desc[0x118:]) != 0 && !hasKeyTranslation(desc, keyCount)) || be.Uint32(desc[0xac:]) != uint32(len(desc)) || be.Uint32(desc[0xc0:])&^uint32(0x80000000) != 0 {
		return nil, nil, nil
	}
	if f.Formats[0].Data == nil || f.Formats[0].Data.Size() > 1<<24-pageSize {
		return nil, nil, fmt.Errorf("ibmi save: record format exceeds RS540 segment capacity")
	}
	schema, err := star.ReadAll(f.Formats[0].Data)
	if err != nil {
		return nil, nil, err
	}
	if len(schema) < 127 {
		return nil, nil, fmt.Errorf("ibmi save: truncated RS540 field table")
	}
	// The 0184 external format with all three CCSIDs unspecified adopts
	// the install encoding. A binary (0186) format retains 65535.
	convert := options.ccsid != 0 && be.Uint16(schema[44:]) == 0x0184 &&
		be.Uint32(schema[29:]) == 0xffffffff && be.Uint16(schema[33:]) == 0xffff
	if convert {
		be.PutUint16(schema[29:], options.ccsid)
	}
	count := int(be.Uint16(schema[125:]))
	length := 172 + count*16
	// Some RS540 descriptions declare a second field table just before
	// the key list. Its offset and size follow the format binding, even
	// when saved keys shift that binding within the description.
	externalOffset := int(be.Uint32(desc[len(desc)-0x5d:]))
	externalLength := int(be.Uint32(desc[len(desc)-0x59:]))
	if externalLength != 0 && (externalOffset != len(desc)+length || externalLength != 8+count*32) {
		return nil, nil, nil
	}
	keyOffset := len(desc) + length + externalLength
	keyLength := 0
	if keyCount != 0 {
		keyLength = 2 + keyCount*4
		if be.Uint32(desc[14:]) != uint32(keyOffset) || be.Uint32(desc[18:]) != uint32(keyLength) ||
			be.Uint32(desc[0x154:]) != 0x360 || be.Uint32(desc[0x14c:]) != uint32(len(desc)-0xc0) {
			return nil, nil, nil
		}
	}
	// A saved prefetch cache can occupy the remaining file body. Cold
	// restore ends at the key list and does not retain cache entries.
	end := uint32(keyOffset + keyLength)
	if identifier != nil {
		be.PutUint32(desc[len(desc)-0x20:], end)
		end += uint32(len(identifier))
	}
	if len(longName) != 0 {
		nameOffset := (end + 15) &^ 15
		be.PutUint32(desc[len(desc)-0x16:], nameOffset)
		end = nameOffset + uint32(len(longName))
	}
	if saved := be.Uint32(desc[0x15c:]); hadPrefetch && saved >= end && saved%pageSize == 0 {
		be.PutUint32(desc[0x15c:], end)
	}
	if uint32(length) != be.Uint32(desc[0xb0:]) || be.Uint32(desc[0x15c:]) != end {
		return nil, nil, nil
	}
	for _, base := range []uint64{address, format, library, owner, formatOwner} {
		if base == 0 || base&segmentOffsetMask != 0 {
			return nil, nil, fmt.Errorf("ibmi save: invalid database segment placement")
		}
	}
	if address == format || address == owner || format == formatOwner || address == library || format == library || address == formatOwner || format == owner {
		return nil, nil, fmt.Errorf("ibmi save: overlapping database placement")
	}
	link := len(desc) - 0x98
	if len(f.RawName) != 30 || be.Uint64(desc[link:])&segmentOffsetMask != 0x1900 || be.Uint64(schema[8:])&segmentOffsetMask != 0x1900 {
		return nil, nil, fmt.Errorf("ibmi save: invalid file or record format binding")
	}
	compiled, external, err := compilePhysicalFields(schema, desc[0xc0], desc[0xb4:0xba], externalLength, convert, options.ccsid)
	if err != nil || compiled == nil {
		return nil, nil, err
	}
	if kind == 0xc260 && hadPrefetch {
		clear(desc[0x16e:0x170])
	}
	clear(desc[0x290:0x2a4])
	be.PutUint64(desc[link:], format+0x1900)
	// An external record format from the distribution's BSYS library
	// becomes an independent format on the target. Keep its source name.
	formatSource := desc[link+0x26:]
	if formatSource[0] == 0xc5 && textIdentifier(formatSource[11:21]) == "BSYS" && bytes.Equal(desc[link+0x1c:link+0x26], schema[52:62]) {
		formatSource[0] = 0xd5
	}
	formatParent := address
	if options.formatDirectory != 0 {
		formatParent = options.formatDirectory
	}
	be.PutUint64(schema[8:], formatParent+0x1900)
	body := append(desc, compiled...)
	body = append(body, external...)
	if keyCount != 0 {
		body = be.AppendUint16(body, uint16(keyCount))
		for i := range keyCount {
			key := desc[0x360+i*16:]
			field := be.Uint16(key[11:])
			if field == 0 || int(field) > count {
				return nil, nil, fmt.Errorf("ibmi save: invalid physical-file key field")
			}
			if key[10] != 0 || key[14] != 0 || key[15] != 0 {
				return nil, nil, nil
			}
			body = be.AppendUint16(body, field)
			body = be.AppendUint16(body, uint16(key[13]))
		}
	}
	if len(longName) != 0 {
		offset := int(be.Uint32(desc[len(desc)-0x16:]))
		body = append(body, make([]byte, offset-len(body))...)
		body = append(body, longName...)
	}
	body = append(body, identifier...)
	primary := f.databasePrimary(body, address, library, owner, tod)
	// The RS540 QUSRLIBS restore marks the file primary, including source
	// physical files. Its separate QDBSHR format retains the default flags.
	if options.userLibrary {
		primary[0xc9] |= 1
	}
	// Granting private authority to a shipped *EXCLUDE file materializes
	// its public-authority class in the file header as well as the user indexes.
	if options.privateGrant {
		if f.Public != 0x0040 {
			return nil, nil, fmt.Errorf("ibmi save: unsupported private-grant public authority")
		}
		primary[0xc8] = 0x20
	}
	fmtName := bytes.Repeat([]byte{0x40}, 30)
	copy(fmtName, schema[52:62])
	secondary := databaseSpace(0x1951, fmtName, schema, format, 0, formatOwner, 0xff1c, tod)
	if len(constraints) > 0 {
		name := bytes.Repeat([]byte{0x40}, 30)
		copy(name, []byte{0xd8, 0xc4, 0xc2, 0xc6, 0xc3, 0xe2}) // QDBFCS
		be.PutUint64(constraints[8:], address+0x1900)
		constraints = append(constraints[:len(constraints):len(constraints)], bytes.Repeat([]byte{0x5c}, 16)...)
		space := databaseSpace(0x1958, name, constraints, options.constraintSpace, 0, owner, 0xff1c, tod)
		be.PutUint16(space[0x42:], 0xa000)
		space[0xc8] = 0x60
		*options.constraint = space
	}
	return primary, secondary, nil
}

// compilePhysicalFields emits the access-method field table and the optional
// external field table shared by restored and SQL-created physical files.
// The caller supplies a validated format header and its six file attributes.
func compilePhysicalFields(schema []byte, flags byte, attributes []byte, externalLength int, convert bool, ccsid uint16) ([]byte, []byte, error) {
	be := binary.BigEndian
	form := be.Uint16(schema[44:])
	name := textIdentifier(schema[52:62])
	unkeyedTriggerCatalog := form == 0x01c6 && name == "QADBXTRIGC" || form == 0x01ca && name == "QADBXTRIGD"
	englishTriggerCatalog := ccsid == 37 && (form == 0x41da && name == "QADBXTRIGB" || unkeyedTriggerCatalog)
	englishSpecialFields := ccsid == 37 && form == 0x01ce && name == "QADBXSFLD"
	if englishSpecialFields {
		be.PutUint16(schema[29:], ccsid)
	}
	if ccsid == 37 && unkeyedTriggerCatalog {
		schema[16] &^= 0x80
		be.PutUint16(schema[29:], ccsid)
		if form == 0x01ca {
			be.PutUint16(schema[44:], 0x01ce)
		}
	}
	count := int(be.Uint16(schema[125:]))
	length := 172 + count*16
	compiled := make([]byte, length)
	be.PutUint32(compiled, uint32(length))
	be.PutUint16(compiled[8:], 0x0b90)
	compiled[40], compiled[96] = 0x80, 3
	compiled[97] = (flags & 0x80) >> 2
	copy(compiled[98:104], attributes)
	be.PutUint32(compiled[104:], uint32(count))
	be.PutUint32(compiled[108:], 172)
	external := make([]byte, externalLength)
	if len(external) != 0 {
		initExternalFields(external, count, be.Uint16(schema[44:]))
	}
	at := 127
	for i := range count {
		if at+35 > len(schema) {
			return nil, nil, fmt.Errorf("ibmi save: truncated database field %d", i+1)
		}
		field := schema[at:]
		size := int(be.Uint16(field))
		if size < 35 || size > len(field) {
			return nil, nil, fmt.Errorf("ibmi save: invalid database field length")
		}
		if englishSpecialFields && size >= 81 && be.Uint16(field[79:]) == 0x7025 {
			be.PutUint16(field[79:], ccsid)
		}
		if englishTriggerCatalog {
			restoreTriggerCatalogField(field[:size])
		}
		typ := be.Uint16(field[22:])
		// The 419a neutral SQL format's single-byte CHAR and TIMESTAMP
		// fields carry 7025 on media. English restore selects CCSID 37.
		if form == 0x419a && ccsid == 37 && size >= 81 && (typ == 4 || typ == 0xd) && be.Uint16(field[79:]) == 0x7025 {
			be.PutUint16(field[79:], ccsid)
		}
		if convert && typ == 4 {
			if size < 81 {
				return nil, nil, fmt.Errorf("ibmi save: missing character-field CCSID")
			}
			if be.Uint16(field[79:]) == 0xffff {
				be.PutUint16(field[79:], ccsid)
			}
		}
		entry := compiled[172+i*16:]
		be.PutUint16(entry, typ)
		if size > 39 && field[39]&0x80 != 0 {
			entry[6] = 2 // null-capable field
		} else if size > 39 && field[39]&0x40 != 0 && (form&0xffe0 == 0x01c0 || form == 0x41fa || form == 0x419a || form == 0x41da) {
			entry[6] = 1 // explicitly declared NOT NULL
		}
		switch typ {
		case 2, 3:
			digits, scale := be.Uint16(field[31:]), be.Uint16(field[33:])
			if digits > 255 || scale > digits {
				return nil, nil, fmt.Errorf("ibmi save: invalid numeric field precision")
			}
			entry[2], entry[3] = byte(scale), byte(digits)
		case 0, 1, 4:
			copy(entry[2:4], field[29:31])
			if typ == 4 && size >= 81 && be.Uint16(schema[44:]) == 0x01dc &&
				field[35] == 0xc2 && be.Uint16(field[79:]) == 0xffff {
				entry[7] = 0x22
			}
		case 5, 0x8005:
			// Unicode graphic fields measure storage in bytes and declare a
			// character count separately. A varying field includes a length.
			if size < 81 {
				return nil, nil, nil
			}
			ccsid := be.Uint16(field[79:])
			if ccsid != 1200 && ccsid != 13488 {
				return nil, nil, nil
			}
			chars := int(be.Uint16(field[31:]))
			width := chars * 2
			be.PutUint16(entry, 6)
			be.PutUint16(entry[2:], uint16(chars))
			entry[7], entry[10] = 0x20, 0x20
			if typ == 0x8005 {
				width += 2
				allocation := be.Uint16(field[75:])
				if int(allocation) > chars*2 {
					return nil, nil, nil
				}
				be.PutUint16(entry[4:], allocation)
				entry[7] |= 0x80
			}
			if width != int(be.Uint16(field[29:])) {
				return nil, nil, nil
			}
		case 6, 0x8006:
			if size < 36 {
				return nil, nil, nil
			}
			if len(external) != 0 {
				if form != 0x41da || field[35] != 0xd6 {
					return nil, nil, nil
				}
				be.PutUint16(entry, 4)
			} else {
				switch field[35] {
				case 0xc5: // E
					be.PutUint16(entry, 8)
				case 0xd6: // O
					be.PutUint16(entry, 9)
				default:
					return nil, nil, nil
				}
			}
			width := be.Uint16(field[29:])
			if typ == 0x8006 {
				if size < 77 || width < 2 {
					return nil, nil, fmt.Errorf("ibmi save: short varying DBCS field")
				}
				width -= 2
				allocation := be.Uint16(field[75:])
				if allocation > width {
					return nil, nil, fmt.Errorf("ibmi save: invalid varying DBCS allocation")
				}
				be.PutUint16(entry[4:], allocation)
				entry[7] |= 0x80
			}
			be.PutUint16(entry[2:], width)
		case 0x4004, 0x4005, 0x4006:
			// A character large object has a fixed external locator and a
			// separate four-byte maximum length in the field definition.
			if typ == 0x4006 && (form != 0x41da || field[35] != 0xd6) {
				return nil, nil, nil
			}
			if size < 104 || be.Uint16(field[29:]) == 0 || be.Uint32(field[100:]) == 0 {
				return nil, nil, fmt.Errorf("ibmi save: invalid character large object definition")
			}
			be.PutUint16(entry, 4)
			copy(entry[2:4], field[29:31])
			entry[7] = 0x90
			copy(entry[4:6], field[75:77])
			copy(entry[12:16], field[100:104])
			if typ == 0x4005 {
				be.PutUint16(entry, 6)
				entry[7], entry[10] = 0xb0, 0x20
			}
		case 0x8004:
			if size < 77 {
				return nil, nil, fmt.Errorf("ibmi save: short varying character field")
			}
			width := be.Uint16(field[29:])
			allocation := be.Uint16(field[75:])
			if width < 2 || allocation > width-2 {
				return nil, nil, fmt.Errorf("ibmi save: invalid varying field allocation")
			}
			be.PutUint16(entry, 4)
			be.PutUint16(entry[2:], width-2)
			be.PutUint16(entry[4:], allocation)
			entry[7] = 0x80
			if size >= 81 && be.Uint16(field[79:]) == 1208 {
				entry[7] |= 0x20
				entry[10] = 0x20
			}
		case 0x0b, 0x0c, 0x0d:
			// Date, time and timestamp have distinct internal widths.
			widths := [...]uint16{10, 8, 26}
			internal := [...]uint16{4, 3, 10}
			if be.Uint16(field[29:]) != widths[typ-0x0b] {
				return nil, nil, nil
			}
			be.PutUint16(entry[2:], internal[typ-0x0b])
		default:
			return nil, nil, nil
		}
		if len(external) != 0 {
			row := external[8+i*32:]
			writeExternalField(row, i+1, field, entry)
		}
		at += size
	}
	return compiled, external, nil
}

// The language-neutral trigger catalog carries mixed CCSID 937 text and
// tagged CCSID 37 fields. The English installation stores ordinary SBCS
// types for the mixed text and retains its Unicode graphic columns.
func restoreTriggerCatalogField(field []byte) {
	if len(field) < 81 {
		return
	}
	be := binary.BigEndian
	kind, ccsid := be.Uint16(field[22:]), be.Uint16(field[79:])
	switch {
	case ccsid == 937 && field[35] == 0xd6 && (kind == 6 || kind == 0x8006 || kind == 0x4006):
		be.PutUint16(field[22:], kind-2)
		field[35] = 0
		be.PutUint16(field[79:], 37)
	case ccsid == 0x7025 && (kind == 4 || kind == 0xd):
		be.PutUint16(field[79:], 37)
	}
}

// The catalog stores the file owner's authority separately from public
// authority. The save representation sets bit 0x0080 in the former.
func (f DatabaseFile) databasePrimary(body []byte, address, library, owner, tod uint64) []byte {
	data := databaseSpace(0x1901, f.RawName, body, address, library, owner, f.Public, tod)
	binary.BigEndian.PutUint16(data[0xa2:], f.ownerRights)
	return data
}

// Both the physical file and its member can carry this external field layout.
func initExternalFields(table []byte, count int, form uint16) {
	be := binary.BigEndian
	be.PutUint32(table, uint32(len(table)))
	version := uint16(0x0102)
	if form&0xfff0 == 0x01c0 || form == 0x41a6 || form == 0x41e2 || form == 0x41e6 || form == 0x41ea {
		version = 0x0100
	}
	be.PutUint16(table[4:], version)
	be.PutUint16(table[6:], uint16(count))
}

// writeExternalField emits one 32-byte row of the 0102 external field table.
func writeExternalField(row []byte, ordinal int, field, entry []byte) {
	be := binary.BigEndian
	typ := be.Uint16(field[22:])
	be.PutUint16(row, uint16(ordinal))
	copy(row[2:6], entry[:4])
	switch typ {
	case 4:
		copy(row[4:6], field[29:31])
		row[6] = entry[7] & 2
	case 0x4004, 0x4005, 0x4006:
		row[6] = 0x90
		copy(row[8:12], entry[12:16])
	case 0x8004, 0x8005, 0x8006:
		row[6] = 0x80
	case 0x0b, 0x0c, 0x0d:
		// Each external value uses a character representation.
		be.PutUint16(row[2:], 4)
		copy(row[4:6], field[29:31])
		row[15] = [...]byte{3, 4, 9}[typ-0x0b]
	}
}

func databaseSpace(typ uint16, name, body []byte, address, library, owner uint64, public uint16, tod uint64) []byte {
	capacity := (len(body) + pageSize - 1) &^ (pageSize - 1)
	data := make([]byte, pageSize+capacity)
	be := binary.BigEndian
	be.PutUint16(data, 1)
	be.PutUint16(data[2:], uint16(len(data)/512))
	be.PutUint32(data[4:], 0x03c00090)
	be.PutUint64(data[8:], address)
	be.PutUint16(data[16:], 1)
	be.PutUint64(data[24:], address+pageSize)
	be.PutUint16(data[32:], 0x8100)
	be.PutUint16(data[34:], typ)
	copy(data[36:66], name)
	be.PutUint16(data[66:], 0xe000)
	be.PutUint32(data[0x44:], uint32(capacity))
	be.PutUint32(data[0x48:], uint32(len(data)/512))
	be.PutUint16(data[0x4c:], public)
	be.PutUint16(data[0x4e:], 0x0301)
	be.PutUint64(data[0x50:], tod)
	be.PutUint64(data[0x58:], owner)
	be.PutUint64(data[0x68:], library)
	be.PutUint64(data[0x70:], address)
	be.PutUint16(data[0x78:], 2)
	be.PutUint64(data[0x80:], tod)
	be.PutUint64(data[0xa0:], 0x0000ff1c00000001)
	be.PutUint64(data[0xc8:], 0xe000000004040000)
	be.PutUint16(data[0xf0:], 1)
	copy(data[pageSize:], body)
	return data
}
