package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// The header references strings using one-based four-byte word indices.
// The compiler also keeps indices into its original parameter workspace.
type sqlRoutineTree []byte

func (t *sqlRoutineTree) name(value string) uint32 {
	slot := uint32(len(*t)/4 + 1)
	*t = binary.BigEndian.AppendUint16(*t, uint16(len(value)))
	*t = append(*t, cp037(value)...)
	for len(*t)%4 != 0 {
		*t = append(*t, 0x40)
	}
	return slot
}

func (r registeredRoutine) parseTree(ext, language, style string, results uint16, columns map[string][]byte, beginOffset uint16) ([]byte, error) {
	be := binary.BigEndian
	t := make(sqlRoutineTree, 136)
	be.PutUint16(t, 0x161)
	be.PutUint32(t[4:], uint32(len(columns["SIGNATURE"])/2))
	be.PutUint32(t[8:], 9)
	pos := t.name(r.key[0])
	be.PutUint32(t[44:], pos)
	pos = t.name(r.name)
	be.PutUint32(t[40:], pos)

	// Parameter-list nodes are compiled before the names at the end of the
	// stored tree. Their word indices still address that original workspace.
	cursor := uint32(len(t)/4 + 1)
	for _, param := range r.parameters {
		if param.name != "" {
			words := uint32(16)
			if r.compiled {
				words = 12
			}
			cursor += words + uint32((len(param.name)+5)/4)
		}
		if param.explicitCCSID {
			cursor += 16
		} else if param.forBitData {
			cursor += 8
		}
		at := 20
		if param.rowType != "P" {
			at = 16
		}
		if be.Uint32(t[at:]) == 0 {
			be.PutUint32(t[at:], cursor)
		}
		cursor += 8
	}

	specific := specificClause.FindStringSubmatch(r.clauses)
	if specific != nil {
		pos = t.name(r.key[1])
		be.PutUint32(t[76:], pos)
		if specific[1] != "" || language == "SQL" {
			pos = t.name(r.key[0])
			be.PutUint32(t[80:], pos)
		}
	} else {
		t[35] = 1
		pos = t.name(r.name)
		be.PutUint32(t[76:], pos)
		if len(r.name) < 10 {
			t = append(t, 0x40, 0x40, 0x40, 0x40)
		}
		if r.name != r.key[1] {
			slot := int(pos-1) * 4
			if len(r.key[1])+2 > len(t)-slot {
				return nil, fmt.Errorf("generated specific name does not fit")
			}
			be.PutUint16(t[slot:], uint16(len(r.key[1])))
			copy(t[slot+2:], cp037(r.key[1]))
		}
	}
	library, object, qualified := strings.Cut(ext, "/")
	program, symbol, service := strings.Cut(object, "(")
	if !qualified || !ValidSQLSystemName(library) || !ValidSQLSystemName(program) {
		return nil, fmt.Errorf("invalid external program %q", ext)
	}
	pos = t.name(library)
	be.PutUint16(t[60:], uint16(pos))
	pos = t.name(program)
	be.PutUint16(t[64:], uint16(pos))
	be.PutUint16(t[52:], 1)
	if service {
		var ok bool
		symbol, ok = strings.CutSuffix(symbol, ")")
		if !ok || symbol == "" {
			return nil, fmt.Errorf("invalid external procedure %q", symbol)
		}
	} else if language == "SQL" && r.kind == "FUNCTION" {
		symbol = program
	}
	if symbol != "" {
		be.PutUint16(t[52:], 3)
		pos = t.name(symbol)
		be.PutUint16(t[68:], uint16(pos))
	}
	t[33] = map[string]byte{"C": 1, "COBOL": 2, "PLI": 4, "C++": 11, "SQL": 10}[language]
	t[34] = map[string]byte{"GENERAL": 0xf1, "NULLS": 0xf2, "DB2SQL": 0xf4, "SQL": 0}[style]
	if resultClause.MatchString(r.clauses) {
		t[37] = 0x40
		be.PutUint16(t[38:], results)
	}
	words := " " + r.clauses + " "
	switch {
	case strings.Contains(words, " NO SQL "):
		t[70] = 1
	case strings.Contains(words, " READS SQL DATA "):
		t[70] = 2
	case strings.Contains(words, " MODIFIES SQL DATA "):
		t[70] = 3
	}
	if strings.Contains(words, " NOT FENCED ") {
		t[94] = 0x80
	}
	if r.kind == "FUNCTION" {
		be.PutUint16(t, 0x163)
		t[36] |= 1
		be.PutUint16(t[102:], uint16(len(r.parameters)))
		if strings.Contains(words, " RETURNS NULL ON NULL INPUT ") {
			t[94] |= 0x40
		}
		if strings.Contains(words, " ALLOW PARALLEL ") {
			t[94] |= 8
		}
		if strings.Contains(words, " DISALLOW PARALLEL ") {
			t[95] |= 0x40
		}
		if strings.Contains(words, " FINAL CALL ") && !strings.Contains(words, " NO FINAL CALL ") {
			t[94] |= 0x10
		}
		copy(t[96:100], columns["SCRATCHPAD"])
		if n, ok := columns["CARD"]; ok {
			t[95] |= 8
			copy(t[112:120], n)
		}
	}
	if r.compiled {
		if len(r.name) > 10 {
			return nil, fmt.Errorf("compiled routine has long system name")
		}
		be.PutUint16(t[120:], uint16(len(r.name)))
		copy(t[122:132], cp037(r.name))
		be.PutUint16(t[132:], uint16(len(r.key[0])))
		copy(t[134:136], cp037(r.key[0]))
	} else {
		t[71] = 0x20
	}
	if language == "SQL" {
		std := false
		if _, opt, found := strings.Cut(r.clauses, "SET OPTION "); found {
			if strings.ReplaceAll(opt, " ", "") != "SQLCURRULE=*STD" {
				return nil, fmt.Errorf("unsupported SQL routine SET OPTION %q", opt)
			}
			std = true
		}
		// RS540 constructs the compound-statement node after the parameter
		// list and its 76-word routine context. An explicit SPECIFIC
		// clause and a SET OPTION clause allocate additional workspace.
		body := cursor + 76
		if specific != nil {
			body++
		}
		if std {
			body += 2
		}
		be.PutUint32(t[88:], body)
		be.PutUint16(t[100:], beginOffset)
		t[37] |= 0x20
		t[72] = 1
		t.appendCompileOptions(r.key[0], r.kind, std)
	}
	if len(t) > 1024 {
		return nil, fmt.Errorf("parse tree exceeds RS540 column width")
	}
	return t, nil
}

// An RS540 CREATE DISTINCT TYPE ... AS VARCHAR(40) FOR BIT DATA binds the
// source function MAP in both directions. The two generated casts share the
// result, source and coercion nodes. Their input descriptors have different
// lengths for a varying string and the distinct ROWID type.
func (r registeredRoutine) rowIDCastTree() []byte {
	be := binary.BigEndian
	t := make(sqlRoutineTree, 136)
	be.PutUint16(t, 0x163)
	be.PutUint32(t[4:], 1)
	be.PutUint32(t[8:], 9)
	t[35], t[36], t[71], t[103] = 1, 1, 0x20, 2
	pos := t.name(r.key[0])
	be.PutUint32(t[44:], pos)
	pos = t.name(r.name)
	be.PutUint32(t[40:], pos)
	start := uint32(len(t)/4 + 1)
	param := start + 16
	if r.parameters[0].kind == "ROWID" {
		param += 10
	}
	be.PutUint32(t[16:], start+50)
	be.PutUint32(t[20:], param)
	be.PutUint32(t[24:], start+132)
	be.PutUint32(t[88:], start+149)
	t.name(r.key[1])
	t = append(t, 0x40, 0x40, 0x40, 0x40)
	pos = t.name("MAP")
	be.PutUint32(t[76:], pos)
	pos = t.name(r.key[0])
	be.PutUint32(t[80:], pos)
	return t
}

// The compound SQL routine keeps its compile options after the name vector.
// An SQL procedure has node 016a and a table function has node 016b. Both
// link to the same SQL option descriptor and counted default schema.
func (t *sqlRoutineTree) appendCompileOptions(schema, kind string, std bool) {
	be := binary.BigEndian
	start := uint32(len(*t)/4 + 1)
	be.PutUint32((*t)[28:], start)
	var opts [136]byte
	node := uint16(0x16a)
	if kind == "FUNCTION" {
		node = 0x16b
	}
	be.PutUint16(opts[:], node)
	be.PutUint32(opts[4:], start+8)
	be.PutUint16(opts[32:], 0x160)
	be.PutUint32(opts[40:], start+16)
	// RS540 system-naming defaults. SQLCURRULE selects the standard
	// current-routine rules and records an explicit option in the mask.
	be.PutUint16(opts[66:], 0xfffb)
	be.PutUint32(opts[68:], 0xf4c400d5)
	opts[72] = 0x8a
	if std {
		opts[65] = 1
		opts[72] = 0x89
	}
	copy(opts[74:], []byte{0x4b, 0x17, 0x61, 0x1b, 0x7a, 0x5c})
	copy(opts[80:], cp037("HEX                ENU       "))
	be.PutUint16(opts[110:], 0x02d3)
	opts[114] = 0xe2
	be.PutUint16(opts[128:], 0x1f)
	be.PutUint16(opts[133:], uint16(start+34))
	*t = append(*t, opts[:]...)
	t.name(schema)
}
