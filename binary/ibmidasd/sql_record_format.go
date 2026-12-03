package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// RS540 catalog creation programs carry literal CREATE TABLE statements.
// Their 1951 field table retains the SQL name, external name, display heading,
// CCSID, requested inline allocation and the lexical form of a default value.
var (
	catalogTable     = regexp.MustCompile(`^\s*CREATE\s+TABLE\s+[A-Z0-9_]+\s*/\s*[A-Z0-9_]+\s*\(`)
	catalogColumn    = regexp.MustCompile(`^\s*("[A-Z0-9_]+"|[A-Z0-9_]+)\s+(?:FOR\s+(?:COLUMN\s+)?("[A-Z0-9_]+"|[A-Z0-9_]+)\s+)?(VARCHAR|CHAR|INTEGER|INT|SMALLINT|BIGINT|TIMESTAMP|BLOB|CLOB|DBCLOB)\b(?:\s*\(\s*([0-9]+[KM]?)\s*\))?(?:\s+ALLOCATE\s*\(\s*([0-9]+)\s*\))?`)
	catalogAttribute = regexp.MustCompile(`^(?:(NOT\s+NULL)\b|(FOR\s+BIT\s+DATA)\b|CCSID\s+([0-9]+)\b|(WITH\s+DEFAULT)\b(?:\s+(CURRENT\s+TIMESTAMP\b|NULL\b|-?[0-9]+|'(?:[^']|'')*'))?)`)
	catalogKey       = regexp.MustCompile(`^\s*(?:CONSTRAINT\s+([A-Z0-9_]+)\s+)?PRIMARY\s+KEY\s*\(\s*([A-Z0-9_]+(?:\s*,\s*[A-Z0-9_]+)*)\s*\)\s*\)\s*;?$`)
)

// SQLRecordFields encodes the columns of an RS540 physical catalog table.
// The 127-byte format header and the primary-key description are separate.
func SQLRecordFields(ddl string) ([]byte, error) {
	return sqlRecordFields(ddl, nil)
}

func sqlRecordFields(ddl string, key *SQLPrimaryKey) ([]byte, error) {
	start := catalogTable.FindStringIndex(ddl)
	if start == nil {
		return nil, fmt.Errorf("ibmi SQL format: expected CREATE TABLE with a qualified name")
	}
	rest := strings.TrimSpace(ddl[start[1]:])
	names := make(map[string]uint16)
	systemNames := make(map[string]bool)
	var fields []byte
	offset := 0
	for {
		column := catalogColumn.FindStringSubmatch(rest)
		if column == nil {
			return nil, fmt.Errorf("ibmi SQL format: invalid column %d", len(names)+1)
		}
		name, system := strings.Trim(column[1], `"`), strings.Trim(column[2], `"`)
		if system == "" {
			system = name
		}
		if names[name] != 0 || systemNames[system] || len(system) > 10 || len(name) > 40 {
			return nil, fmt.Errorf("ibmi SQL format: unsupported or duplicate column %s", name)
		}
		names[name], systemNames[system] = uint16(len(names)+1), true
		rest = strings.TrimSpace(rest[len(column[0]):])
		var attrs sqlColumnAttributes
		for {
			m := catalogAttribute.FindStringSubmatch(rest)
			if m == nil {
				break
			}
			switch {
			case m[1] != "" && !attrs.notNull:
				attrs.notNull = true
			case m[2] != "" && !attrs.bits && attrs.ccsid == "":
				attrs.bits = true
			case m[3] != "" && !attrs.bits && attrs.ccsid == "":
				attrs.ccsid = m[3]
			case m[4] != "" && !attrs.withDefault:
				attrs.withDefault, attrs.literal = true, m[5]
			default:
				return nil, fmt.Errorf("ibmi SQL format: duplicate attribute for %s", name)
			}
			rest = strings.TrimSpace(rest[len(m[0]):])
		}
		field, width, err := sqlCatalogField(name, system, column[3], column[4], column[5], attrs, offset)
		if err != nil {
			return nil, fmt.Errorf("ibmi SQL format: %s: %w", name, err)
		}
		fields = append(fields, field...)
		offset += width
		if strings.TrimSpace(strings.TrimSuffix(rest, ";")) == ")" {
			return fields, nil
		}
		if !strings.HasPrefix(rest, ",") {
			return nil, fmt.Errorf("ibmi SQL format: unexpected clause after %s", name)
		}
		rest = strings.TrimSpace(rest[1:])
		if k := catalogKey.FindStringSubmatch(rest); k != nil {
			seen := make(map[uint16]bool)
			if key != nil {
				key.Name = k[1]
			}
			for _, column := range strings.Split(k[2], ",") {
				ordinal := names[strings.TrimSpace(column)]
				if ordinal == 0 || seen[ordinal] {
					return nil, fmt.Errorf("ibmi SQL format: unknown or duplicate key column %s", column)
				}
				seen[ordinal] = true
				if key != nil {
					key.Fields = append(key.Fields, ordinal)
				}
			}
			return fields, nil
		}
	}
}

type sqlColumnAttributes struct {
	notNull, withDefault, bits bool
	ccsid, literal             string
}

func sqlCatalogField(name, system, kind, length, allocation string, attrs sqlColumnAttributes, offset int) ([]byte, int, error) {
	literal := attrs.literal
	const fixed = 144
	be := binary.BigEndian
	f := make([]byte, fixed)
	systemName := cp037(system + strings.Repeat(" ", 10-len(system)))
	copy(f[2:], systemName)
	copy(f[12:], systemName)
	f[24] = 3
	f[83], f[84] = 0xff, 0xff
	width := 0
	switch kind {
	case "INT", "INTEGER", "SMALLINT", "BIGINT":
		if length != "" || allocation != "" {
			return nil, 0, fmt.Errorf("unexpected integer size or allocation")
		}
		width, f[32] = 4, 9
		if kind == "SMALLINT" {
			width, f[32] = 2, 4
		} else if kind == "BIGINT" {
			width, f[32] = 8, 18
		}
	case "TIMESTAMP":
		if length != "" || allocation != "" {
			return nil, 0, fmt.Errorf("unexpected timestamp size or allocation")
		}
		width, f[23], f[80] = 26, 0x0d, 37
		be.PutUint16(f[77:], 0x09ee)
	case "BLOB", "CLOB", "DBCLOB":
		scale := uint64(1)
		if strings.HasSuffix(length, "M") {
			scale, length = 1<<20, strings.TrimSuffix(length, "M")
		} else if strings.HasSuffix(length, "K") {
			scale, length = 1<<10, strings.TrimSuffix(length, "K")
		}
		maximum, err := strconv.ParseUint(length, 10, 31)
		if err != nil || maximum == 0 || maximum*scale > 0x7fffffff {
			return nil, 0, fmt.Errorf("invalid large object length")
		}
		maximum *= scale
		be.PutUint32(f[100:], uint32(maximum))
		if allocation != "" {
			n, err := strconv.ParseUint(allocation, 10, 16)
			if err != nil || n > maximum {
				return nil, 0, fmt.Errorf("invalid large object inline allocation")
			}
			be.PutUint16(f[75:], uint16(n))
		}
		// V5R4's external locator ends on a 16-byte boundary. The
		// descriptor records the padding following its 29-byte base.
		width = ((offset + 29 + 15) &^ 15) - offset
		be.PutUint16(f[104:], uint16(width-29))
		f[22], f[23] = 0x40, 4
		switch kind {
		case "BLOB":
			be.PutUint16(f[79:], 65535)
		case "CLOB":
			be.PutUint16(f[79:], 37)
		case "DBCLOB":
			f[23], f[39], f[95] = 5, 1, 16
			be.PutUint16(f[79:], 13488)
		}
	default:
		n, err := strconv.ParseUint(length, 10, 16)
		if err != nil || n == 0 {
			return nil, 0, fmt.Errorf("invalid character length")
		}
		width = int(n)
		f[23], f[80] = 4, 37
		if kind == "VARCHAR" {
			f[22], f[39] = 0x80, 8
			width += 2
		}
		if allocation != "" {
			s, err := strconv.ParseUint(allocation, 10, 16)
			if err != nil || kind != "VARCHAR" || s > n {
				return nil, 0, fmt.Errorf("invalid inline allocation")
			}
			be.PutUint16(f[75:], uint16(s))
		}
	}
	if attrs.bits {
		if kind != "VARCHAR" && kind != "CHAR" {
			return nil, 0, fmt.Errorf("FOR BIT DATA requires a character column")
		}
		f[35] = 0xc8
		be.PutUint16(f[79:], 65535)
	}
	if attrs.ccsid != "" {
		ccsid, err := strconv.ParseUint(attrs.ccsid, 10, 16)
		if err != nil || kind != "DBCLOB" || ccsid != 13488 {
			return nil, 0, fmt.Errorf("unsupported explicit CCSID %s", attrs.ccsid)
		}
	}
	if offset+width > 65535 {
		return nil, 0, fmt.Errorf("external record exceeds 16-bit offsets")
	}
	be.PutUint16(f[25:], uint16(offset))
	be.PutUint16(f[27:], uint16(offset))
	be.PutUint32(f[106:], uint32(offset))
	be.PutUint16(f[29:], uint16(width))
	if !attrs.notNull {
		f[39] |= 0x80
	} else if !attrs.withDefault {
		f[39] |= 0x40
	}
	if strings.HasPrefix(literal, "CURRENT") {
		if kind != "TIMESTAMP" {
			return nil, 0, fmt.Errorf("CURRENT TIMESTAMP default on %s", kind)
		}
		be.PutUint16(f[49:], fixed)
		f = append(f, 0, 3, 6)
	} else if literal == "NULL" {
		be.PutUint16(f[49:], fixed)
		f = append(f, 0, 8, 0x30)
		f = append(f, cp037("*NULL")...)
	} else if literal != "" {
		encoded, err := charmap.CodePage037.NewEncoder().String(literal)
		if err != nil || len(encoded) > 65535-fixed-256 {
			return nil, 0, fmt.Errorf("invalid default literal")
		}
		be.PutUint16(f[49:], fixed)
		f = be.AppendUint16(f, uint16(3+len(encoded)))
		f = append(f, 0)
		f = append(f, encoded...)
	}
	heading := cp037(name)
	be.PutUint16(f[69:], uint16(len(f)))
	if len(heading) > 20 {
		f = append(f, heading[:20]...)
		f = append(f, 0xff)
		f = append(f, heading[20:]...)
	} else {
		f = append(f, heading...)
	}
	be.PutUint16(f[67:], uint16(len(f))-be.Uint16(f[69:]))
	if name != system {
		be.PutUint16(f[53:], uint16(len(f)))
		f = be.AppendUint16(f, 8)
		f = append(f, make([]byte, 6)...)
		f = be.AppendUint16(f, uint16(len(heading)))
		f = append(f, heading...)
	}
	be.PutUint16(f, uint16(len(f)))
	return f, width, nil
}

// SQLRecordFormat creates the 1951 format body for an RS540 SQL catalog
// table. Its parent is the installed file segment and its name is the short
// record format name. Column offsets and the level identifier are derived
// from the declaration before binding the file.
func SQLRecordFormat(ddl, name string, parent uint64) ([]byte, error) {
	body, _, err := SQLKeyedRecordFormat(ddl, name, parent)
	return body, err
}

// SQLKeyedRecordFormat also returns the 1-based field ordinals of the
// primary key, in declaration order, resolved by SQL column name.
func SQLKeyedRecordFormat(ddl, name string, parent uint64) ([]byte, []uint16, error) {
	body, key, err := CompileSQLRecordFormat(ddl, name, parent, 0xffff, 2)
	return body, key.Fields, err
}

// SQLPrimaryKey contains the optional constraint name and one-based field ordinals.
type SQLPrimaryKey struct {
	Name   string
	Fields []uint16
}

// CompileSQLRecordFormat encodes the creation context alongside the SQL
// columns. RS540 QDBFIXIQ uses CCSID 37 for field descriptions; QSQEXIT1
// uses the job CCSID marker. These are separate from a column's data CCSID.
func CompileSQLRecordFormat(ddl, name string, parent uint64, definitionCCSID uint16, formatFlags byte) ([]byte, SQLPrimaryKey, error) {
	var key SQLPrimaryKey
	if parent == 0 || parent&0xffffff != 0 || !ValidSQLSystemName(name) {
		return nil, key, fmt.Errorf("ibmi SQL format: invalid parent or record format name")
	}
	fields, err := sqlRecordFields(ddl, &key)
	if err != nil {
		return nil, key, err
	}
	be := binary.BigEndian
	end := (127 + len(fields) + 15) &^ 15
	body := make([]byte, end+128)
	be.PutUint64(body[8:], parent+0x1900)
	body[16] = formatFlags
	be.PutUint16(body[31:], 37)
	be.PutUint32(body[39:], uint32(end))
	body[43] = 0x80
	form := uint16(0x01cc)
	commonCCSID := uint16(0)
	mixedCCSID := false
	binaryLOB := false
	be.PutUint32(body[46:], uint32(len(body)))
	copy(body[52:125], bytes.Repeat([]byte{0x40}, 73))
	copy(body[52:], cp037(name))
	count, width := 0, 0
	for at := 0; at < len(fields); at += int(be.Uint16(fields[at:])) {
		count++
		be.PutUint16(fields[at+83:], definitionCCSID)
		width += int(be.Uint16(fields[at+29:]))
		kind := be.Uint16(fields[at+22:])
		if kind == 0x0d {
			form |= 0x10
		}
		if kind&0x4000 != 0 {
			body[43] |= 0x10
		}
		if kind == 0x4005 {
			body[16] |= 0x80
			form |= 0x4020
		}
		ccsid := be.Uint16(fields[at+79:])
		if kind == 0x4004 && ccsid == 65535 {
			binaryLOB = true
		}
		// A FOR BIT DATA column has no character conversion. Its binary
		// CCSID does not override the table's common character encoding.
		if ccsid != 0 && fields[at+35] != 0xc8 {
			if commonCCSID == 0 {
				commonCCSID = ccsid
			} else if commonCCSID != ccsid {
				mixedCCSID = true
			}
		}
	}
	if mixedCCSID {
		form &^= 4
		if !binaryLOB || body[16]&0x80 != 0 {
			form |= 2
		}
	} else {
		if commonCCSID == 0 {
			commonCCSID = 37
		}
		be.PutUint16(body[29:], commonCCSID)
	}
	be.PutUint16(body[44:], form)
	be.PutUint16(body[50:], uint16(width))
	be.PutUint16(body[125:], uint16(count))
	copy(body[127:], fields)
	level := sqlFormatLevel(fields, body[52:62], uint16(width), uint16(count))
	copy(body[62:], cp037(level))
	return body, key, nil
}

var catalogSystemName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,9}$`)

// ValidSQLSystemName reports whether name is an unquoted SQL system object name.
func ValidSQLSystemName(name string) bool { return catalogSystemName.MatchString(name) }

// For each stored SQL column, QDBLVLID includes
// two copies of 53 bytes per field. Normalization removes presentation
// data, default-value offsets, and alias pointers. A 54-byte sum receives
// successive big-endian chunks of 6 through 52 bytes, cycling in that order.
func sqlFormatLevel(fields, name []byte, width, count uint16) string {
	be := binary.BigEndian
	stream := make([]byte, 0, 106*int(count)+52)
	for at := 0; at < len(fields); at += int(be.Uint16(fields[at:])) {
		var field [53]byte
		copy(field[:], fields[at+2:at+55])
		clear(field[33:37])
		field[37] &^= 1
		clear(field[38:])
		kind := be.Uint16(fields[at+22:])
		if kind&0x4000 != 0 {
			copy(field[38:42], fields[at+100:at+104])
		}
		if kind == 0x0d {
			copy(field[51:], fields[at+77:at+79])
		}
		stream = append(stream, field[:]...)
		stream = append(stream, field[:]...)
	}
	n := len(stream)
	stream = append(stream, make([]byte, 52)...)
	var total, term big.Int
	size, doubleAt := 6, 0x2345e
	for at := 0; at < n; {
		if at == doubleAt {
			total.Lsh(&total, 1)
			doubleAt += 0x2345e
		}
		term.SetBytes(stream[at : at+size])
		total.Add(&total, &term)
		at += size
		size++
		if size > 52 {
			size = 6
		}
	}
	var seed [54]byte
	copy(seed[6:], name)
	be.PutUint16(seed[16:], width)
	be.PutUint16(seed[18:], count)
	total.Add(&total, term.SetBytes(seed[:]))
	var folded uint64
	for i := 0; i < 9; i++ {
		folded += total.Uint64() & 0xffffffffffff
		total.Rsh(&total, 48)
	}
	return fmt.Sprintf("%013X", folded)
}
