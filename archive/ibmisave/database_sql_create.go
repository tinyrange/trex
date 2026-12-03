package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/binary/ibmidasd"
	"github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// sqlTablePlacement identifies the objects attached to one journaled RS540
// physical table. The record format and file have independent creation times.
type sqlTablePlacement struct {
	file, format, member, directory, triggers, constraints, journal uint64
	library, owner, formatOwner                                     uint64
	created, formatCreated, formatUpdated, updated                  uint64
	formatName, longName                                            string
	journalSlot                                                     uint16
	formatDirectory                                                 uint64
	definitionCCSID                                                 uint16
	formatFlags                                                     byte
}

func (f DatabaseFile) createSQLPhysical(ddl, name, user, system string, flags []byte, p sqlTablePlacement) ([]byte, []byte, error) {
	be := binary.BigEndian
	// Physical SQL files with a primary key share the same English access
	// defaults on RS540. Read only the common attributes from the saved
	// description. All addresses, dimensions, keys and dates are built anew.
	if f.Description == nil || f.Description.Size() < 0x430 || len(flags) != 6 {
		return nil, nil, fmt.Errorf("ibmi SQL file: missing keyed SQL attributes")
	}
	src := make([]byte, 0x430)
	if _, err := star.ReadFullAt(f.Description, src, 0); err != nil {
		return nil, nil, err
	}
	if be.Uint16(src) != 0xc2e8 || be.Uint32(src[0xac:]) != 0x430 || be.Uint16(src[8:]) != 1 || src[0xc0]&0x80 == 0 {
		return nil, nil, fmt.Errorf("ibmi SQL file: expected single-key RS540 SQL physical attributes")
	}
	used := make(map[uint64]bool)
	bindings := []uint64{p.file, p.format, p.member, p.triggers, p.library, p.owner, p.formatOwner}
	for _, optional := range []uint64{p.directory, p.journal, p.constraints, p.formatDirectory} {
		if optional != 0 {
			bindings = append(bindings, optional)
		}
	}
	for _, a := range bindings {
		if a == 0 || a&segmentOffsetMask != 0 || used[a] {
			return nil, nil, fmt.Errorf("ibmi SQL file: invalid segment binding %#x", a)
		}
		used[a] = true
	}
	formatName := p.formatName
	if formatName == "" {
		formatName = name
	}
	if !ibmidasd.ValidSQLSystemName(name) || len(p.longName) > 128 || p.journalSlot > 65534 {
		return nil, nil, fmt.Errorf("ibmi SQL file: invalid name or journal slot")
	}
	parent := p.file
	if p.formatDirectory != 0 {
		parent = p.formatDirectory
	}
	schema, key, err := ibmidasd.CompileSQLRecordFormat(ddl, formatName, parent, p.definitionCCSID, p.formatFlags)
	keys := key.Fields
	if err != nil {
		return nil, nil, err
	}
	if (len(keys) == 0) != (p.constraints == 0) {
		return nil, nil, fmt.Errorf("ibmi SQL file: primary key and constraint-space placement disagree")
	}
	if len(user) == 0 || len(user) > 10 || len(system) == 0 || len(system) > 8 || p.updated < p.created || p.formatUpdated < p.formatCreated {
		return nil, nil, fmt.Errorf("ibmi SQL file: invalid creation attributes")
	}
	creator, err := charmap.CodePage037.NewEncoder().String(fmt.Sprintf("%-10s%-8s", user, system))
	if err != nil {
		return nil, nil, err
	}
	date, err := memberDate(p.created)
	if err != nil {
		return nil, nil, err
	}
	count := int(be.Uint16(schema[125:]))
	core := 0x420 + 16*len(keys)
	compiled, external, err := compilePhysicalFields(schema, 0x80, make([]byte, 6), 8+32*count, false, 0)
	if err != nil {
		return nil, nil, err
	}
	if compiled == nil {
		return nil, nil, fmt.Errorf("ibmi SQL file: unsupported field type")
	}
	keyOffset := core + len(compiled) + len(external)
	keySize := (2 + 4*len(keys) + 15) &^ 15
	if len(keys) == 0 {
		keySize = 0
	}
	usedSize := keyOffset + keySize
	longOffset := 0
	var longName []byte
	if p.longName != "" {
		longOffset = (usedSize + 15) &^ 15
		longName, err = charmap.CodePage037.NewEncoder().Bytes([]byte(p.longName))
		if err != nil || len(longName) > 128 {
			return nil, nil, fmt.Errorf("ibmi SQL file: invalid SQL name")
		}
		usedSize = longOffset + 16 + len(longName)
	}
	body := make([]byte, usedSize)
	copy(body[:0x36], src[:0x36])
	copy(body[0x36:], flags)
	body[0x3c] = src[0x3c]
	copy(body[61:], date)
	copy(body[0x4c:0x7e], src[0x4c:0x7e])
	copy(body[0xa9:0xac], src[0xa9:0xac])
	body[0xc0] = 0x80
	copy(body[0xd0:0xdc], src[0xd0:0xdc])
	copy(body[0x128:0x12c], src[0x128:0x12c])
	copy(body[0x292:], creator)
	copy(body[core-0x42:core], src[0x430-0x42:0x430])
	if schema[44]&0x40 != 0 {
		body[1] |= 2
	}
	if longOffset != 0 {
		be.PutUint32(body[core-0x16:], uint32(longOffset))
		be.PutUint16(body[core-0x12:], 1)
		be.PutUint16(body[longOffset:], uint16(16+len(longName)))
		body[longOffset+4] = byte(len(longName))
		copy(body[longOffset+16:], longName)
	}
	fields := sqlFormatColumns(schema)
	if schema[43]&0x10 != 0 {
		var largest uint32
		for _, field := range fields {
			kind := be.Uint16(field[22:])
			if kind&0x4000 == 0 {
				continue
			}
			limit := be.Uint32(field[100:])
			largest = max(largest, limit)
			// Limits are expressed in characters for DBCLOB. Its data
			// occupies two bytes per character in an MI segment.
			size := uint64(limit)
			if kind == 0x4005 {
				size *= 2
			}
			if size > segmentOffsetMask {
				body[0x289] |= 0x80
			}
		}
		body[0x280] = 0x20
		be.PutUint32(body[0x281:], largest)
	}
	if len(keys) == 0 && be.Uint16(schema[44:]) == 0x41ea {
		for i, field := range fields {
			if field[39]&0xc0 == 0x40 {
				compiled[172+i*16+6] = 1
			}
		}
	}
	width := 0
	list := body[keyOffset:]
	if len(keys) != 0 {
		be.PutUint16(list, uint16(len(keys)))
	}
	for i, ordinal := range keys {
		field := fields[ordinal-1]
		key := body[0x360+i*16:]
		copy(key[:10], field[2:12])
		be.PutUint16(key[11:], ordinal)
		if be.Uint16(field[22:]) == 0 {
			key[13] = 0x40
		}
		width += int(be.Uint16(field[29:]))
		be.PutUint16(list[2+i*4:], ordinal)
		be.PutUint16(list[4+i*4:], uint16(key[13]))
	}
	be.PutUint32(body[2:], uint32(core))
	be.PutUint16(body[8:], uint16(len(keys)))
	be.PutUint16(body[10:], uint16(width))
	be.PutUint32(body[14:], uint32(keyOffset))
	be.PutUint32(body[18:], uint32(keySize))
	be.PutUint32(body[0xac:], uint32(core))
	be.PutUint32(body[0xb0:], uint32(len(compiled)))
	be.PutUint32(body[0xdc:], uint32(count))
	be.PutUint64(body[0xe8:], p.member+0xd10)
	be.PutUint64(body[0xf8:], p.member+0xd10)
	if p.directory != 0 {
		be.PutUint64(body[0x118:], p.directory+0x1900)
	}
	be.PutUint32(body[0x12c:], uint32(core-0x40))
	be.PutUint32(body[0x13c:], uint32(width))
	copy(body[0x140:], schema[50:52])
	be.PutUint32(body[0x148:], uint32(len(keys)))
	be.PutUint32(body[0x14c:], uint32(core-0xc0))
	be.PutUint32(body[0x154:], 0x360)
	be.PutUint32(body[0x15c:], uint32(len(body)))
	be.PutUint64(body[0x178:], p.triggers+0x1900)
	if p.constraints != 0 {
		be.PutUint64(body[core-0xb8:], p.constraints+0x1900)
	}
	be.PutUint64(body[core-0x98:], p.format+0x1900)
	copy(body[core-0x7c:], schema[52:62])
	body[core-0x72] = 0xd5 // N: independently created record format
	be.PutUint32(body[core-0x5d:], uint32(core+len(compiled)))
	be.PutUint32(body[core-0x59:], uint32(len(external)))
	be.PutUint32(body[core-0x55:], uint32(keyOffset))
	be.PutUint32(body[core-0x51:], uint32(keySize))
	be.PutUint16(body[core-0x4d:], uint16(len(keys)))
	be.PutUint32(body[core-0x4b:], uint32(width))
	be.PutUint32(body[core-0x47:], uint32(width))
	if len(keys) == 0 {
		body[0] &^= 2
		be.PutUint16(body[12:], 0x00d5)
		clear(body[14:22])
		clear(body[0x154:0x158])
		clear(body[core-0x55 : core-0x51])
	}
	copy(body[core:], compiled)
	copy(body[core+len(compiled):], external)
	rawName := bytes.Repeat([]byte{0x40}, 30)
	fileName, err := charmap.CodePage037.NewEncoder().String(name)
	if err != nil {
		return nil, nil, err
	}
	copy(rawName, fileName)
	primary := databaseSpace(0x1901, rawName, body, p.file, p.library, p.owner, 0x3f10, p.created)
	be.PutUint16(primary[32:], 0x81e8)
	be.PutUint64(primary[0x80:], p.updated)
	if p.journal != 0 {
		be.PutUint64(primary[0x88:], p.journal+0x340+uint64(p.journalSlot)*64)
		be.PutUint64(primary[0x98:], 0x0020000000000000|p.journal>>24)
		be.PutUint16(primary[0xa0:], p.journalSlot)
	}
	if name == "QADBERAP" {
		// QDBFIXIQ creates the recovery file as QSYS and registers one
		// enabled external trigger on its physical description.
		be.PutUint16(primary[32:], 0x8100)
		be.PutUint16(primary[pageSize+0xd9:], 937)
		primary[pageSize+0x165] = 1
	} else {
		primary[0xc9] = 1
	}
	copy(rawName, schema[52:62])
	format := databaseSpace(0x1951, rawName, schema, p.format, 0, p.formatOwner, 0xff1c, p.formatCreated)
	be.PutUint64(format[0x80:], p.formatUpdated)
	return primary, format, nil
}

// sqlFormatColumns indexes a format produced by SQLKeyedRecordFormat.
func sqlFormatColumns(schema []byte) [][]byte {
	be := binary.BigEndian
	count := int(be.Uint16(schema[125:]))
	fields := make([][]byte, 0, count)
	for pos := 127; len(fields) < count; {
		n := int(be.Uint16(schema[pos:]))
		fields = append(fields, schema[pos:pos+n])
		pos += n
	}
	return fields
}
