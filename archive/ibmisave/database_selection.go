package ibmisave

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"

	"golang.org/x/text/encoding/charmap"
)

// In an RS540 logical file, each format has a select-all rule or a
// conditional select followed by an unconditional omit. Rule lengths
// include the two-byte length itself. The final key array is aligned.
type selectionComparison byte

const (
	selectEqual     selectionComparison = 1
	selectNotEqual  selectionComparison = 2
	selectLessEqual selectionComparison = 4
	selectGreater   selectionComparison = 5
)

type selectionTerm struct {
	name, literal, otherName                        []byte
	numeric                                         bool
	literalKind, precision                          byte
	otherField, otherRecordOperand, otherKeyOperand int
	character, conjunction                          bool
	comparison                                      selectionComparison
	field, recordOperand, keyOperand                int
}

type logicalSelection struct {
	terms          []selectionTerm
	operands       []int // distinct physical field ordinals, in record order
	omit           bool
	keyExpressions []byte
}

func readLogicalSelections(data []byte, count int) ([]logicalSelection, error) {
	be := binary.BigEndian
	pos := 0
	next := func() ([]byte, error) {
		if pos > len(data)-2 {
			return nil, fmt.Errorf("ibmi save: missing logical selection rule")
		}
		n := int(be.Uint16(data[pos:]))
		if n < 20 || n > len(data)-pos {
			return nil, fmt.Errorf("ibmi save: invalid logical selection length")
		}
		r := data[pos : pos+n]
		pos += n
		return r, nil
	}
	rules := make([]logicalSelection, count)
	for i := range rules {
		row, err := next()
		if err != nil {
			return nil, err
		}
		operation := textIdentifier(row[2:5])
		if operation == "SAL" {
			if len(row) != 20 || len(bytes.Trim(row[5:15], "\x00\x40")) != 0 || len(bytes.Trim(row[15:], "\x00")) != 0 {
				return nil, nil
			}
			continue
		}
		for {
			if operation != "SVA" && operation != "OEQ" && operation != "SEQ" && operation != "SNE" && operation != "SLE" && operation != "SGT" && ((operation != "AEQ" && operation != "ANE") || len(rules[i].terms) == 0) {
				return nil, nil
			}
			var literal, otherName []byte
			numeric := false
			if len(row) < 27 || !bytes.Equal(row[15:21], []byte{0, 1, 1, 0, 0, 0}) || int(row[21]) != len(row)-20 {
				return nil, nil
			}
			switch {
			case bytes.Equal(row[22:26], []byte{2, 0, 0, 0}):
				if len(row)-26 > 10 {
					return nil, nil
				}
				otherName = bytes.Repeat([]byte{0x40}, 10)
				copy(otherName, row[26:])
			case bytes.Equal(row[22:26], []byte{0, 0x10, 0, 0}):
				number, err := charmap.CodePage037.NewDecoder().String(string(row[26:]))
				if err != nil {
					return nil, err
				}
				value, err := strconv.ParseInt(number, 10, 16)
				if err != nil {
					return nil, nil
				}
				literal = be.AppendUint16(nil, uint16(value))
				numeric = true
			case len(row) >= 29 && bytes.Equal(row[22:26], []byte{0, 0x40, 0, 0}) && row[26] == 0xe7 && row[27] == 0x7d && row[len(row)-1] == 0x7d:
				literal, err = hex.DecodeString(textIdentifier(row[28 : len(row)-1]))
				if err != nil {
					return nil, fmt.Errorf("ibmi save: invalid selection hex literal")
				}
			case len(row) >= 29 && bytes.Equal(row[22:27], []byte{0, 0, 0, 0, 0x7d}) && row[len(row)-1] == 0x7d:
				literal = row[27 : len(row)-1]
				if bytes.IndexByte(literal, 0x7d) >= 0 {
					return nil, nil
				}
			default:
				return nil, nil
			}
			if otherName == nil && (len(literal) == 0 || len(literal) > 255) {
				return nil, fmt.Errorf("ibmi save: invalid selection literal width")
			}
			comparison := selectNotEqual
			switch operation {
			case "SEQ", "AEQ", "SVA", "OEQ":
				comparison = selectEqual
			case "SGT":
				comparison = selectGreater
			case "SLE":
				comparison = selectLessEqual
			}
			if operation == "OEQ" {
				rules[i].omit = true
			}
			rules[i].terms = append(rules[i].terms, selectionTerm{name: row[5:15], literal: literal, otherName: otherName, numeric: numeric, character: row[26] == 0x7d, conjunction: operation == "AEQ" || operation == "ANE", comparison: comparison})
			row, err = next()
			if err != nil {
				return nil, err
			}
			operation = textIdentifier(row[2:5])
			if (!rules[i].omit && operation == "OAL") || (rules[i].omit && operation == "SAL") {
				if len(row) != 20 || len(bytes.Trim(row[5:15], "\x00\x40")) != 0 || len(bytes.Trim(row[15:], "\x00")) != 0 {
					return nil, nil
				}
				break
			}
		}
	}
	if len(data)-pos >= 16 || len(bytes.Trim(data[pos:], "\x00")) != 0 {
		return nil, nil
	}
	return rules, nil
}

// A key's saved ordinal is its position in the logical key mapping. The
// expression which reads the record resolves its field by DDS name.
func selectionFields(schema []byte, count int) (map[string]int, error) {
	be := binary.BigEndian
	if len(schema) < 127 || count != int(be.Uint16(schema[125:])) {
		return nil, fmt.Errorf("ibmi save: inconsistent selection schema")
	}
	fields := make(map[string]int, count)
	at := 127
	for i := range count {
		if at > len(schema)-35 {
			return nil, fmt.Errorf("ibmi save: truncated selection field")
		}
		length := int(be.Uint16(schema[at:]))
		if length < 35 || length > len(schema)-at {
			return nil, fmt.Errorf("ibmi save: invalid selection field length")
		}
		name := string(schema[at+12 : at+22])
		if fields[name] != 0 {
			return nil, fmt.Errorf("ibmi save: ambiguous selection field")
		}
		fields[name] = i + 1
		at += length
	}
	return fields, nil
}

// DDS compares fixed-width character operands using the field's padding.
func (r selectionTerm) literalForWidth(width int) []byte {
	if width == len(r.literal) {
		return r.literal
	}
	if !r.character || width < len(r.literal) || width > 255 {
		return nil
	}
	value := bytes.Repeat([]byte{0x40}, width)
	copy(value, r.literal)
	return value
}

// Numeric DDS constants are stored in the packed field's own width.
func (t selectionTerm) packedLiteral(precision int) []byte {
	if len(t.literal) != 2 || precision < 1 || precision > 31 {
		return nil
	}
	value := int(int16(binary.BigEndian.Uint16(t.literal)))
	data := make([]byte, precision/2+1)
	sign := byte(0xf)
	if value < 0 {
		value = -value
		sign = 0xd
	}
	data[len(data)-1] = sign
	for i := 0; i < precision; i++ {
		j := len(data) - 1 - (i+1)/2
		data[j] |= byte(value%10) << uint(4*((i+1)%2))
		value /= 10
	}
	if value != 0 {
		return nil
	}
	return data
}

// Every distinct comparison field contributes one additional expression,
// even when multiple alternatives compare the field with different values.
func (rule *logicalSelection) locateOperands(fields map[string]int) bool {
	for i := range rule.terms {
		t := &rule.terms[i]
		t.field = fields[string(t.name)]
		required := []int{t.field}
		if t.otherName != nil {
			t.otherField = fields[string(t.otherName)]
			required = append(required, t.otherField)
		}
		for _, field := range required {
			if field == 0 {
				return false
			}
			j, found := slices.BinarySearch(rule.operands, field)
			if !found {
				rule.operands = slices.Insert(rule.operands, j, field)
			}
		}
	}
	for i := range rule.terms {
		t := &rule.terms[i]
		before, _ := slices.BinarySearch(rule.operands, t.field)
		t.recordOperand = t.field + before + 1
		if t.otherField != 0 {
			before, _ = slices.BinarySearch(rule.operands, t.otherField)
			t.otherRecordOperand = t.otherField + before + 1
		}
	}
	return true
}

func (rule *logicalSelection) bind(fields map[string]int, table []byte) []byte {
	be := binary.BigEndian
	n := int(be.Uint16(table[16:]))
	if !rule.locateOperands(fields) {
		return nil
	}
	for i := range rule.terms {
		t := &rule.terms[i]
		if t.field > n {
			return nil
		}
		field := table[32+96*(t.field-1):]
		kind, width := be.Uint16(field[34:]), be.Uint16(field[36:])
		if field[38] != 0 {
			return nil
		}
		switch {
		case t.numeric && kind == 3 && (width == 1 || width == 7):
			t.literal = t.packedLiteral(int(width))
			if t.literal == nil {
				return nil
			}
			t.literalKind, t.precision = 3, byte(width)
		case t.numeric && kind == 0 && width == 2:
		case !t.numeric && kind == 4:
			t.literalKind = 4
		default:
			return nil
		}
		if t.otherField != 0 {
			right := table[32+96*(t.otherField-1):]
			if !bytes.Equal(field[34:39], right[34:39]) {
				return nil
			}
		} else {
			if t.precision != 0 {
				width = uint16(len(t.literal))
			}
			t.literal = t.literalForWidth(int(width))
			if t.literal == nil {
				return nil
			}
		}
	}
	if n+len(rule.operands) > 0xffff {
		return nil
	}
	out := make([]byte, 0, len(table)+96*len(rule.operands))
	out = append(out, table[:32]...)
	for i := 1; i <= n; i++ {
		row := table[32+96*(i-1) : 32+96*i]
		out = append(out, row...)
		if _, found := slices.BinarySearch(rule.operands, i); found {
			out = append(out, row...)
			out[len(out)-96+60] = 2
			if kind := be.Uint16(row[34:]); kind == 0 || kind == 3 {
				be.PutUint16(out[len(out)-96+32:], 2)
			}
		}
	}
	out = append(out, table[32+96*n:]...)
	be.PutUint32(out, uint32(len(out)))
	be.PutUint16(out[16:], uint16(n+len(rule.operands)))
	internal := 32 + 96*(n+len(rule.operands)) + 2 + 32*n + 2
	for i := 1; i <= n; i++ {
		before, _ := slices.BinarySearch(rule.operands, i)
		be.PutUint16(out[internal+32*(i-1):], uint16(i+before))
	}
	return out
}

// The 0304 table evaluates key fields against the base record. Format
// selectors in the packed key have no corresponding field expression.
func (rule *logicalSelection) collectKeys(rows, table []byte, fields map[string]int) bool {
	be := binary.BigEndian
	total := int(be.Uint16(table[16:]))
	added := make(map[int]bool)
	appendField := func(field int) bool {
		if field < 1 {
			return false
		}
		before, match := slices.BinarySearch(rule.operands, field)
		n := field + before
		if n > total || match && n >= total {
			return false
		}
		row := 32 + 96*(n-1)
		rule.keyExpressions = append(rule.keyExpressions, table[row:row+96]...)
		if n < total && table[row+96+60] == 0x0b && be.Uint32(table[row+96:]) == 0x10000|uint32(n) {
			input := len(rule.keyExpressions) / 96
			rule.keyExpressions = append(rule.keyExpressions, table[row+96:row+192]...)
			be.PutUint32(rule.keyExpressions[input*96:], 0x30000|uint32(input))
		}
		if match && !added[field] {
			rule.keyExpressions = append(rule.keyExpressions, table[row+96:row+192]...)
			for i := range rule.terms {
				if rule.terms[i].otherField == field {
					rule.terms[i].otherKeyOperand = len(rule.keyExpressions) / 96
				}
				if rule.terms[i].field == field {
					rule.terms[i].keyOperand = len(rule.keyExpressions) / 96
				}
			}
			added[field] = true
		}
		return true
	}
	for pos := 0; pos < len(rows); pos += 16 {
		name := rows[pos : pos+10]
		if len(bytes.Trim(name, "\x40")) != 0 && !appendField(fields[string(name)]) {
			return false
		}
	}
	for _, field := range rule.operands {
		if !added[field] && !appendField(field) {
			return false
		}
	}
	return len(rule.keyExpressions) > 0
}

// Each comparison consumes a field and a literal. Consecutive select
// groups are alternatives; an AND continues the current group.
func (r logicalSelection) appendPredicate(area []byte, kind int) ([]byte, int) {
	be := binary.BigEndian
	constants := 0
	for _, t := range r.terms {
		if t.otherField == 0 {
			constants++
		}
	}
	p := make([]byte, 16+16*constants)
	be.PutUint32(p[12:], uint32(constants))
	instruction := func(tag, code byte) {
		pos := len(p)
		p = append(p, make([]byte, 16)...)
		p[pos], p[pos+7] = tag, code
	}
	fieldOperand := func(number int) {
		pos := len(p)
		instruction(0, 0)
		be.PutUint16(p[pos:], uint16(kind))
		be.PutUint16(p[pos+2:], uint16(number))
	}
	groups, constant := 0, 0
	for i, t := range r.terms {
		left, right := t.recordOperand, t.otherRecordOperand
		if kind == 3 {
			left, right = t.keyOperand, t.otherKeyOperand
		}
		fieldOperand(left)
		if right != 0 {
			fieldOperand(right)
		} else {
			lit := p[16+16*constant:]
			be.PutUint32(lit, uint32(len(area)))
			lit[4] = t.literalKind
			lit[6], lit[11] = byte(len(t.literal)), 0x40
			if t.precision != 0 {
				lit[6] = t.precision
			}
			copy(lit[12:], []byte{0x40, 0x40, 0x40, 0x40})
			area = append(area, t.literal...)
			constant++
			pos := len(p)
			instruction(1, 0)
			be.PutUint16(p[pos+6:], uint16(constant))
		}
		instruction(4, byte(t.comparison))
		if t.conjunction {
			instruction(4, 13)
		}
		if i+1 == len(r.terms) || !r.terms[i+1].conjunction {
			if r.omit {
				instruction(4, 14)
			} else {
				instruction(4, 15)
			}
			if groups > 0 {
				instruction(4, 11)
			}
			groups++
		}
	}
	if r.omit {
		instruction(4, 16)
	}
	be.PutUint32(p, uint32(len(p)))
	be.PutUint16(p[4:], uint16(len(p)/16-1-constants))
	area = append(area, make([]byte, (-len(area))&15)...)
	at := len(area)
	return append(area, p...), at
}

func appendLogicalSelections(body []byte, rules []logicalSelection) ([]byte, error) {
	be := binary.BigEndian
	at := len(body)
	directory := make([]byte, 4+12*len(rules))
	be.PutUint32(directory, uint32(len(directory)))
	base := (at + len(directory) + 15) &^ 15
	if int(be.Uint32(body[0x142:])) != at || int(be.Uint32(body[0x134:])) != base {
		return nil, nil
	}
	area := make([]byte, 16)
	for i, r := range rules {
		sz := 32 + len(r.keyExpressions)
		if len(r.keyExpressions)/96 > 0xffff || len(area)+sz > 1<<24-pageSize-base {
			return nil, fmt.Errorf("ibmi save: logical selection exceeds segment")
		}
		be.PutUint32(directory[12+12*i:], uint32(len(area)))
		header := make([]byte, 32)
		be.PutUint32(header, uint32(sz))
		be.PutUint16(header[4:], 0x0304)
		be.PutUint16(header[16:], uint16(len(r.keyExpressions)/96))
		header[18] = 0x80
		area = append(area, header...)
		area = append(area, r.keyExpressions...)
	}
	for i, r := range rules {
		if len(r.terms) == 0 {
			continue
		}
		if len(r.terms) > 0xffff/6 {
			return nil, fmt.Errorf("ibmi save: too many selection instructions")
		}
		predicateSize := 16 + 16*7*len(r.terms) + 15
		for _, t := range r.terms {
			predicateSize += len(t.literal)
		}
		if len(area)+2*predicateSize > 1<<24-pageSize-base {
			return nil, fmt.Errorf("ibmi save: logical selection exceeds segment")
		}
		var record, key int
		area, record = r.appendPredicate(area, 1)
		area, key = r.appendPredicate(area, 3)
		be.PutUint32(directory[4+12*i:], uint32(key))
		be.PutUint32(directory[8+12*i:], uint32(record))
	}
	be.PutUint32(area, uint32(len(area)))
	be.PutUint32(area[4:], uint32(len(area)))
	body = append(body, directory...)
	body = append(body, make([]byte, base-len(body))...)
	return append(body, area...), nil
}
