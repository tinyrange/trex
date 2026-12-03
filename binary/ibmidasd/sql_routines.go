package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type registeredRoutine struct {
	compiled                         bool
	key                              [2]string
	parameters                       []parameter
	nullable                         bool
	cStrings                         bool
	rowIDCast                        bool
	sqlDeclaration                   string
	name, kind, clauses, declaration string
}

// SQLRoutineArguments holds the two binary columns describing the parameters
// in a SYSROUTINE row. The signature contains only call parameters. The
// parameter array also includes scalar and table result columns.
type SQLRoutineArguments struct {
	Signature, ParameterArray []byte
	Definition                []byte
	beginOffset               uint16
}

// RoutineArguments builds each routine's call signature and parameter array in
// installation order, including the two implicit ROWID cast functions.
func RoutineArguments(declarations []SQLRegistration) ([]SQLRoutineArguments, error) {
	routines, err := parseSQLRoutines(declarations)
	if err != nil {
		return nil, err
	}
	return encodeRoutineArguments(routines)
}

var argumentSQLTypes = map[string]uint16{
	"CHARACTER": 452, "CHARACTER VARYING": 448, "BINARY VARYING": 908,
	"BINARY LARGE OBJECT": 404, "CHARACTER LARGE OBJECT": 408, "DOUBLE-BYTE CHARACTER LARGE OBJECT": 412,
	"SMALLINT": 500, "INTEGER": 496, "BIGINT": 492, "DECIMAL": 484, "TIMESTAMP": 392, "ROWID": 904,
}

func encodeRoutineArguments(routines []registeredRoutine) ([]SQLRoutineArguments, error) {
	var err error
	result := make([]SQLRoutineArguments, len(routines))
	for i, r := range routines {
		if r.sqlDeclaration != "" {
			result[i].Definition, result[i].beginOffset, err = routineDefinition(r.sqlDeclaration)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", r.key[1], err)
			}
		}
		for j, p := range r.parameters {
			typ, ok := argumentSQLTypes[p.kind]
			if !ok {
				return nil, fmt.Errorf("ibmi SQL routine: unsupported parameter type %s", p.kind)
			}
			if p.rowType == "P" {
				result[i].Signature = binary.BigEndian.AppendUint16(result[i].Signature, typ)
			}
			arg, err := r.argument(p, typ, j+1)
			if err != nil {
				return nil, err
			}
			result[i].ParameterArray = append(result[i].ParameterArray, arg...)
		}
		if r.rowIDCast {
			// Both implicit conversions reference the MAP source function and
			// the 40-byte varying base type of the distinct declaration.
			result[i].ParameterArray = append(result[i].ParameterArray, 0xc2, 1, 0xc0, 0, 0, 0, 40, 0, 0, 0, 3)
			result[i].ParameterArray = append(result[i].ParameterArray, cp037("MAP")...)
		}
	}
	return result, nil
}

func (r registeredRoutine) argument(p parameter, typ uint16, ordinal int) ([]byte, error) {
	be := binary.BigEndian
	h := make([]byte, 20)
	ccsid, width := uint16(p.numbers[2]), p.numbers[3]
	be.PutUint16(h, ccsid)
	be.PutUint16(h[7:], typ)
	mode := map[string]byte{"IN": 0xc9, "OUT": 0xd6, "INOUT": 0xc2}[p.mode]
	if p.rowType != "P" {
		mode = 0xd9
	}
	h[6] = mode
	var large []byte
	switch typ {
	case 452, 448, 908, 904:
		if width >= 65535 {
			return nil, fmt.Errorf("ibmi SQL routine: character argument too wide")
		}
		be.PutUint16(h[9:], uint16(width))
		external := uint16(width)
		switch {
		case typ == 908:
			be.PutUint16(h, 0)
			h[11] = 0x42
		case ccsid == 65535:
			h[11] = 0x0a
			if !r.rowIDCast || typ == 904 {
				h[3] = 0x80
			}
		case r.cStrings:
			h[11] = 0xf1
			external++
		case typ == 452:
			h[11] = 4
		default:
			h[11] = 10
		}
		be.PutUint16(h[12:], external)
	case 500, 496, 492:
		// DB2's argument precision for a binary integer excludes the
		// sign and rounds down to whole decimal digits.
		h[9] = byte(p.numbers[1] - 1)
		h[13] = map[uint16]byte{500: 2, 496: 4, 492: 8}[typ]
	case 484:
		h[9], h[10], h[11], h[12], h[13] = byte(p.numbers[1]), byte(p.numbers[0]), 3, byte(p.numbers[0]), byte(p.numbers[1])
	case 392:
		h[10], h[11], h[13] = 26, 13, 27
	case 404, 408, 412:
		h[3], h[11] = 1, 0xe4
		if typ == 412 {
			h[3], h[11] = 0x11, 0xe7
		} else if typ == 408 {
			h[11] = 0xe5
		}
		large = make([]byte, 16)
		be.PutUint16(large, 16)
		be.PutUint32(large[6:], p.numbers[3])
	}
	name := cp037(p.name)
	if len(name) == 0 {
		name = append([]byte{0x3f}, cp037(fmt.Sprintf("%03d", ordinal))...)
	}
	be.PutUint16(h[18:], uint16(len(name)))
	h = append(h, name...)
	return append(h, large...), nil
}

func parseSQLRoutines(declarations []SQLRegistration) ([]registeredRoutine, error) {
	var routines []registeredRoutine
	registered := map[[2]string]bool{}
	for _, decl := range declarations {
		s := strings.Join(strings.Fields(strings.ToUpper(sqlComment.ReplaceAllString(decl.Statement, " "))), " ")
		if cast := distinctRowID.FindStringSubmatch(s); cast != nil {
			a, _ := parseParameter("VARCHAR(40) FOR BIT DATA", "IN", "P")
			b, _ := parseParameter("ROWID", "OUT", "C")
			for _, name := range []string{"ROWID", "VARCHAR"} {
				key := [2]string{cast[1], name}
				if registered[key] {
					return nil, fmt.Errorf("duplicate ROWID cast")
				}
				registered[key] = true
				routines = append(routines, registeredRoutine{key: key, parameters: []parameter{a, b}, nullable: true, rowIDCast: true, kind: "FUNCTION", name: name})
				a, b = b, a
				a.mode, a.rowType, b.mode, b.rowType = "IN", "P", "OUT", "C"
			}
			continue
		}
		h := routineStart.FindStringSubmatch(s)
		if h == nil {
			return nil, fmt.Errorf("unsupported SQL registration %.75q", s)
		}
		schema := h[2]
		if schema == "" {
			schema = decl.Schema
		}
		if schema == "" || len(schema) > 128 || len(h[3]) > 128 {
			return nil, fmt.Errorf("invalid routine identity")
		}
		params, tail, err := parameterList(strings.TrimSpace(s[len(h[0]):]), "IN", "P")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", h[3], err)
		}
		if h[1] == "FUNCTION" {
			returns, ok := strings.CutPrefix(tail, "RETURNS ")
			if !ok {
				return nil, fmt.Errorf("%s: missing return type", h[3])
			}
			if rest, ok := strings.CutPrefix(returns, "TABLE"); ok {
				result, _, err := parameterList(strings.TrimSpace(rest), "OUT", "R")
				if err != nil {
					return nil, err
				}
				params = append(params, result...)
			} else {
				p, err := parseParameter(returns, "OUT", "C")
				if err != nil {
					return nil, err
				}
				params = append(params, p)
			}
		}
		key := [2]string{schema, h[3]}
		if match := specificClause.FindStringSubmatch(tail); match != nil {
			key[1] = match[2]
		} else if registered[key] {
			prefix := key[1][:min(5, len(key[1]))]
			for sequence := 1; registered[key]; sequence++ {
				if sequence > 99999 {
					return nil, fmt.Errorf("specific-name space exhausted")
				}
				key[1] = fmt.Sprintf("%s%05d", prefix, sequence)
			}
		}
		if registered[key] {
			return nil, fmt.Errorf("duplicate SQL specific name %v", key)
		}
		registered[key] = true
		words := " " + tail + " "
		nullable := !strings.Contains(words, " GENERAL ") || strings.Contains(words, " GENERAL WITH NULLS ")
		r := registeredRoutine{
			key: key, kind: h[1], name: h[3], compiled: decl.Compiled, clauses: strings.SplitN(tail, " BEGIN", 2)[0],
			declaration: decl.Statement, parameters: params, nullable: nullable,
			cStrings: strings.Contains(words, " LANGUAGE C ") || strings.Contains(words, " LANGUAGE C++ "),
		}
		if strings.Contains(words, " LANGUAGE SQL ") {
			r.sqlDeclaration = decl.Statement
		}
		routines = append(routines, r)
	}
	return routines, nil
}
