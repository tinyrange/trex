package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// SQLRegistration pairs an RS540 installation statement with its current schema.
type SQLRegistration struct {
	Schema, Statement string
	// Compiled selects the embedded statement form used by QDBSTSPC.
	Compiled bool
}

// SQLParameterData contains the 192-byte records after the default slot in
// SYSPARMS, and the variable-length records after its 32-byte overflow header.
type SQLParameterData struct{ Records, Overflow []byte }

var (
	sqlComment     = regexp.MustCompile(`(?s)/\*.*?\*/`)
	routineStart   = regexp.MustCompile(`^CREATE (PROCEDURE|FUNCTION) (?:([A-Z0-9_]+)\s*[/\.]\s*)?([A-Z0-9_]+)\s*`)
	specificClause = regexp.MustCompile(`\bSPECIFIC (?:([A-Z0-9_]+)\s*[/\.]\s*)?([A-Z0-9_]+)\b`)
	distinctRowID  = regexp.MustCompile(`^CREATE DISTINCT TYPE ([A-Z0-9_]+)/ROWID AS VARCHAR\s*\(40\) ALLOCATE\(26\) FOR BIT DATA$`)
	parameterType  = regexp.MustCompile(`^(?:(INOUT|IN|OUT) )?(?:(\w+) )?(INT|INTEGER|SMALLINT|BIGINT|DECIMAL|VARCHAR|CHAR|VARBINARY|BLOB|CLOB|DBCLOB|TIMESTAMP|ROWID)\b(?:\s*\(\s*([0-9]+)([KM]?)\s*(?:,\s*([0-9]+)\s*)?\))?(?:\s+(?:CCSID\s+([0-9]+)|(FOR BIT DATA)))?`)
)

type parameter struct {
	name, mode, kind, rowType string
	explicitCCSID, forBitData bool
	numbers                   [7]uint32 // scale, precision, CCSID, character/octet lengths, radix and datetime precision
}

func parseParameter(text, mode, rowType string) (parameter, error) {
	c := parameterType.FindStringSubmatch(text)
	if c == nil || len(c[2]) > 128 || (rowType != "C" && strings.TrimSpace(text[len(c[0]):]) != "") {
		return parameter{}, fmt.Errorf("unsupported parameter declaration %.120q", text)
	}
	p := parameter{explicitCCSID: c[7] != "", forBitData: c[8] != "", name: c[2], mode: mode, kind: c[3], rowType: rowType}
	if c[1] != "" {
		p.mode = c[1]
	}
	number := func(s string) (uint64, error) {
		if s == "" {
			return 0, nil
		}
		return strconv.ParseUint(s, 10, 32)
	}
	length, err := number(c[4])
	if err != nil {
		return p, err
	}
	switch c[5] {
	case "K":
		length <<= 10
	case "M":
		length <<= 20
	}
	scale, err := number(c[6])
	if err != nil {
		return p, err
	}
	ccsid, err := number(c[7])
	if err != nil {
		return p, err
	}
	if length > 0x7fffffff || scale > length || ccsid > 65535 {
		return p, fmt.Errorf("invalid parameter attributes")
	}
	switch p.kind {
	case "INT", "INTEGER", "SMALLINT", "BIGINT", "DECIMAL":
		if p.kind == "INT" {
			p.kind = "INTEGER"
		}
		precision := map[string]uint32{"SMALLINT": 5, "INTEGER": 10, "BIGINT": 19, "DECIMAL": uint32(length)}[p.kind]
		p.numbers[0], p.numbers[1], p.numbers[5] = uint32(scale), precision, 10
	case "TIMESTAMP":
		p.numbers[3], p.numbers[6] = 26, 6
	default:
		if p.kind == "ROWID" {
			length = 40
		}
		if length == 0 {
			return p, fmt.Errorf("missing character length")
		}
		octets := length
		if p.kind == "DBCLOB" {
			octets *= 2
		}
		if p.kind == "ROWID" || p.kind == "BLOB" || p.kind == "VARBINARY" || c[8] != "" {
			ccsid = 65535
		}
		if desc, ok := map[string]string{"CHAR": "CHARACTER", "VARCHAR": "CHARACTER VARYING", "VARBINARY": "BINARY VARYING", "BLOB": "BINARY LARGE OBJECT", "CLOB": "CHARACTER LARGE OBJECT", "DBCLOB": "DOUBLE-BYTE CHARACTER LARGE OBJECT"}[p.kind]; ok {
			p.kind = desc
		}
		p.numbers[2], p.numbers[3], p.numbers[4] = uint32(ccsid), uint32(length), uint32(octets)
	}
	return p, nil
}

func parameterList(s, mode, rowType string) ([]parameter, string, error) {
	if !strings.HasPrefix(s, "(") {
		return nil, "", fmt.Errorf("expected parameter list")
	}
	var out []parameter
	start, depth := 1, 1
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
			continue
		case ')':
			depth--
			if depth != 0 {
				continue
			}
		case ',':
			if depth != 1 {
				continue
			}
		default:
			continue
		}
		item := strings.TrimSpace(s[start:i])
		if item != "" {
			p, err := parseParameter(item, mode, rowType)
			if err != nil {
				return nil, "", err
			}
			out = append(out, p)
		} else if start != 1 || s[i] != ')' {
			return nil, "", fmt.Errorf("empty parameter")
		}
		if depth == 0 {
			return out, strings.TrimSpace(s[i+1:]), nil
		}
		start = i + 1
	}
	return nil, "", fmt.Errorf("unterminated parameter list")
}

// SQLParameterRows constructs the SYSPARMS entries in installer order.
func SQLParameterRows(declarations []SQLRegistration) (*SQLParameterData, error) {
	routines, err := parseSQLRoutines(declarations)
	if err != nil {
		return nil, err
	}
	data := new(SQLParameterData)
	for _, r := range routines {
		for i, p := range r.parameters {
			data.addParameter(r.key, uint32(i+1), p, r.nullable)
		}
	}
	return data, nil
}

func (d *SQLParameterData) addParameter(key [2]string, ordinal uint32, p parameter, nullable bool) {
	be := binary.BigEndian
	row := make([]byte, 192)
	row[0] = 0x80
	be.PutUint32(row[56:], ordinal)
	row[144] = cp037(p.rowType)[0]
	nulls := uint32(0x031ac0)
	if p.numbers[5] != 0 {
		nulls = 0x00eac0
	} else if p.kind == "TIMESTAMP" {
		nulls = 0x0332c0
	}
	if p.name == "" {
		nulls |= 0x080000
	}
	be.PutUint32(row[8:], nulls) // the low three bytes are the nullable-field bitmap
	for i, n := range p.numbers {
		be.PutUint32(row[108+i*4:], n)
	}
	var payload, ends []byte
	varchar := func(off, capacity int, hasOverflow bool, s string) {
		v := cp037(s)
		if len(v) > capacity {
			be.PutUint16(row[off:], 0x8000)
			payload = append(payload, v...)
		} else {
			be.PutUint16(row[off:], uint16(len(v)))
			copy(row[off+2:], v)
		}
		if hasOverflow {
			ends = be.AppendUint16(ends, uint16(len(payload)))
		}
	}
	varchar(12, 10, true, key[0])
	varchar(24, 30, true, key[1])
	varchar(60, 5, false, p.mode)
	varchar(68, 18, true, p.name)
	varchar(88, 18, true, p.kind)
	answer := "NO"
	if nullable {
		answer = "YES"
	}
	varchar(136, 3, false, answer)
	varchar(142, 0, true, "")
	varchar(146, 10, true, "")
	varchar(158, 18, true, "")
	varchar(178, 3, false, "NO")
	varchar(186, 3, false, "NO")
	if len(payload) > 0 {
		rrn := uint32(len(d.Records)/192 + 1)
		be.PutUint16(row[1:], 1)
		be.PutUint32(row[3:], uint32(32+len(d.Overflow)))
		be.PutUint16(row[7:], uint16(9+len(ends)+len(payload)))
		d.Overflow = be.AppendUint32(d.Overflow, rrn)
		d.Overflow = append(d.Overflow, ends...)
		d.Overflow = append(d.Overflow, payload...)
		d.Overflow = be.AppendUint32(d.Overflow, rrn)
		d.Overflow = append(d.Overflow, 0x73)
	}
	d.Records = append(d.Records, row...)
}

// SQLParameterSections contains the resident pages of the three secondary
// segments attached to the SQL parameter member.
type SQLParameterSections struct{ Data, Overflow, Allocation []byte }

// MemberSections builds the 0003 data, 0013 overflow and 0010 allocation extents.
// RS540 grows the data extent by eight pages after its first page. The first
// 192-byte slot supplies column defaults and precedes relative record one.
func (d *SQLParameterData) MemberSections(storage uint64) (*SQLParameterSections, error) {
	if d == nil || storage == 0 || storage&0xffffff != 0 || len(d.Records)%192 != 0 {
		return nil, fmt.Errorf("ibmi SQL parameters: invalid record data or storage placement")
	}
	defaults := make([]byte, 192)
	defaults[0] = 0x80
	// All nullable columns have null defaults except NORMALIZE_DATA.
	binary.BigEndian.PutUint32(defaults[8:], 0x0bfbc0)
	defaults[144] = 0x40
	binary.BigEndian.PutUint16(defaults[186:], 2)
	copy(defaults[188:], cp037("NO"))
	return SQLMemberSections(storage, defaults, d.Records, d.Overflow, 1, 1)
}

// SQLMemberSections binds data, overflow and allocation extents to a new
// record store. Data grows in eight-page increments from the initial record
// allocation. Large-object tables allocate their overflow in eight-page units.
func SQLMemberSections(storage uint64, defaults, records, overflowData []byte, firstPages, overflowUnit int) (*SQLParameterSections, error) {
	const page = 4096
	stride := len(defaults)
	if stride == 0 || stride > 32767 || len(records)%stride != 0 || storage == 0 || storage&0xffffff != 0 || firstPages < 1 || firstPages > 4096 || overflowUnit < 0 || (overflowUnit == 0 && len(overflowData) != 0) || overflowUnit > 4096 || len(records)+stride+32 > 1<<24 || len(overflowData)+32 > 1<<24 {
		return nil, fmt.Errorf("ibmi SQL member: invalid record extent")
	}
	need := 32 + stride + len(records)
	pages := firstPages
	if need > pages*page {
		pages += 8 * ((need - pages*page + 8*page - 1) / (8 * page))
	}
	overflowPages := 0
	if overflowUnit != 0 {
		overflowPages = overflowUnit * ((32 + len(overflowData) + page*overflowUnit - 1) / (page * overflowUnit))
	}
	if pages > 4096 || overflowPages > 4096 {
		return nil, fmt.Errorf("ibmi SQL member exceeds MI segment")
	}
	be := binary.BigEndian
	extent := func(kind uint16, n int) []byte {
		h := make([]byte, n*page)
		be.PutUint16(h, kind)
		be.PutUint16(h[2:], uint16(n*8))
		be.PutUint32(h[4:], 0x03b400a4)
		be.PutUint64(h[8:], storage)
		be.PutUint16(h[16:], 1)
		return h
	}
	data := extent(3, pages)
	be.PutUint32(data[24:], uint32(stride))
	be.PutUint16(data[28:], 1)
	copy(data[32:], defaults)
	copy(data[32+stride:], records)
	var overflow []byte
	if overflowPages != 0 {
		overflow = extent(0x13, overflowPages)
		be.PutUint16(overflow[24:], 1)
		copy(overflow[32:], overflowData)
	}
	allocation := extent(0x10, 1)
	allocation[32] = 0x20
	return &SQLParameterSections{data, overflow, allocation}, nil
}

// parameterKeyText reads an indexed VARCHAR from a resident slot or one of
// the first two values in the overflow record's cumulative-offset vector.
func (d *SQLParameterData) parameterKeyText(row []byte, off, capacity, slot int, rrn uint32) ([]byte, error) {
	be := binary.BigEndian
	n := int(be.Uint16(row[off:]))
	if n <= capacity {
		return row[off+2 : off+2+n], nil
	}
	pos := int64(be.Uint32(row[3:])) - 32
	span := int64(be.Uint16(row[7:]))
	if n != 0x8000 || be.Uint16(row[1:]) != 1 || pos < 0 || span < 23 || pos+span > int64(len(d.Overflow)) {
		return nil, fmt.Errorf("ibmi SQL index: invalid overflow link in record %d", rrn)
	}
	ext := d.Overflow[pos : pos+span]
	start := 0
	if slot > 0 {
		start = int(be.Uint16(ext[4+2*(slot-1):]))
	}
	end := int(be.Uint16(ext[4+2*slot:]))
	if end < start || end-start > 128 || end > len(ext)-23 || be.Uint32(ext) != rrn || be.Uint32(ext[len(ext)-5:]) != rrn || ext[len(ext)-1] != 0x73 {
		return nil, fmt.Errorf("ibmi SQL index: invalid variable key in record %d", rrn)
	}
	return ext[18+start : 18+end], nil
}

// SQLParameterIndex contains the root and the per-column counts of distinct
// key prefixes introduced at each level. The four counts sum to the row count.
type SQLParameterIndex struct {
	Root    []byte
	Changes [4]uint32
	Longest int
}

// Index encodes the four-column SYSPARMS access path. The two varying
// identifiers and nullable ROWTYPE have ordered string terminators. Sign
// normalization puts the binary ordinal in order. The RRN follows the key.
func (d *SQLParameterData) Index() (*SQLParameterIndex, error) {
	if d == nil || len(d.Records)%192 != 0 || len(d.Records) == 0 {
		return nil, fmt.Errorf("ibmi SQL index: expected populated 192-byte records")
	}
	be := binary.BigEndian
	result := new(SQLParameterIndex)
	var prefixes [4]map[string]struct{}
	for i := range prefixes {
		prefixes[i] = make(map[string]struct{})
	}
	records := make([]radixRecord, 0, len(d.Records)/192)
	for i := 0; i < len(d.Records); i += 192 {
		row := d.Records[i : i+192]
		rrn := uint32(i/192 + 1)
		if row[0] != 0x80 || row[10]&1 != 0 {
			return nil, fmt.Errorf("ibmi SQL index: inactive row or null primary key at %d", rrn)
		}
		schema, err := d.parameterKeyText(row, 12, 10, 0, rrn)
		if err != nil {
			return nil, err
		}
		name, err := d.parameterKeyText(row, 24, 30, 1, rrn)
		if err != nil {
			return nil, err
		}
		key := make([]byte, 0, len(schema)+len(name)+16)
		key = append(key, schema...)
		key = be.AppendUint16(key, 0x3fff)
		prefixes[0][string(key)] = struct{}{}
		key = append(key, name...)
		key = be.AppendUint16(key, 0x3fff)
		prefixes[1][string(key)] = struct{}{}
		key = be.AppendUint32(key, be.Uint32(row[56:])^0x80000000)
		prefixes[2][string(key)] = struct{}{}
		key = append(key, 0x55, row[144], 0x3f, 0xff)
		prefixes[3][string(key)] = struct{}{}
		result.Longest = max(result.Longest, len(key)+4)
		records = append(records, radixRecord{key: key, data: be.AppendUint32(key, rrn)})
	}
	var prior int
	for i, p := range prefixes {
		result.Changes[i] = uint32(len(p) - prior)
		prior = len(p)
	}
	var err error
	result.Root, err = singleRadix4Block(records, 16*PageBytes)
	if err != nil {
		return nil, err
	}
	return result, nil
}
