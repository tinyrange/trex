package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// SQLRoutineDependencies builds the SYSROUTDEP registrations for the SQL
// procedures and table functions in the RS540 system catalog initialization.
func SQLRoutineDependencies(declarations []SQLRegistration) ([]map[string][]byte, error) {
	routines, err := parseSQLRoutines(declarations)
	if err != nil {
		return nil, err
	}
	var rows []map[string][]byte
	for _, r := range routines {
		if r.sqlDeclaration == "" {
			continue
		}
		deps, err := r.dependencyRows()
		if err != nil {
			return nil, fmt.Errorf("ibmi SQL dependencies %s/%s: %w", r.key[0], r.key[1], err)
		}
		rows = append(rows, deps...)
	}
	return rows, nil
}

func (r registeredRoutine) dependencyRows() ([]map[string][]byte, error) {
	var tokens []string
	err := scanRoutineSQL(r.sqlDeclaration, func(token string, _ byte) {
		if token == "BEGIN" || len(tokens) != 0 {
			tokens = append(tokens, token)
		}
	})
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("missing compound statement")
	}
	var rows []map[string][]byte
	add := func(schema, name, kind string) map[string][]byte {
		row := map[string][]byte{
			"SPECSCHEMA": cp037(r.key[0]), "SPECNAME": cp037(r.key[1]),
			"BSCHEMA": cp037(schema), "BNAME": cp037(name), "BTYPE": cp037(fmt.Sprintf("%-24s", kind)), "IASPNUMBER": {0, 0},
		}
		rows = append(rows, row)
		return row
	}
	for i := 0; i < len(tokens); i++ {
		switch tokens[i] {
		case "TRIM":
			if i+3 >= len(tokens) || tokens[i+1] != "(" || tokens[i+3] != ")" {
				return nil, fmt.Errorf("unsupported TRIM argument")
			}
			// An unresolved column in the temporary outfile has unknown
			// argument type. Declared parameters carry their SQL type.
			typ := uint16(0xffff)
			for _, p := range r.parameters {
				if p.rowType == "P" && p.name == tokens[i+2] {
					value, ok := argumentSQLTypes[p.kind]
					if !ok {
						return nil, fmt.Errorf("unknown argument type %s", p.kind)
					}
					typ = value
				}
			}
			row := add(implicitDependencySchema("SYSIBM"), "TRIM", "FUNCTION")
			row["SIGNATURE"] = binary.BigEndian.AppendUint16(nil, typ)
			row["NUMPARMS"] = []byte{0, 1}
		case "CALL":
			schema, name, next, err := dependencyName(tokens, i+1, r.key[0])
			if err != nil {
				return nil, err
			}
			count, err := dependencyArity(tokens[next:])
			if err != nil {
				return nil, err
			}
			add(schema, name, "PROCEDURE")["NUMPARMS"] = binary.BigEndian.AppendUint16(nil, count)
		case "FROM":
			for {
				schema, name, next, err := dependencyName(tokens, i+1, r.key[0])
				if err != nil {
					return nil, err
				}
				add(schema, name, "FILE")
				i = next - 1
				if next >= len(tokens) || tokens[next] != "," {
					break
				}
				i = next
			}
		}
	}
	return rows, nil
}

func dependencyName(tokens []string, pos int, schema string) (string, string, int, error) {
	ident := func(i int) bool {
		if i >= len(tokens) {
			return false
		}
		ch := tokens[i][0]
		return ch >= 'A' && ch <= 'Z' || strings.ContainsRune("_#$@", rune(ch))
	}
	if !ident(pos) {
		return "", "", 0, fmt.Errorf("expected SQL reference name")
	}
	name := tokens[pos]
	pos++
	if pos < len(tokens) && (tokens[pos] == "." || tokens[pos] == "/") {
		if !ident(pos + 1) {
			return "", "", 0, fmt.Errorf("missing qualified reference name")
		}
		return name, tokens[pos+1], pos + 2, nil
	}
	return implicitDependencySchema(schema), name, pos, nil
}

// The compiler stores an implicitly resolved schema in an 18-character
// field. An explicit qualifier retains its source length in SYSROUTDEP.
func implicitDependencySchema(name string) string {
	return fmt.Sprintf("%-18s", name)
}

func dependencyArity(tokens []string) (uint16, error) {
	if len(tokens) < 2 || tokens[0] != "(" {
		return 0, fmt.Errorf("missing CALL argument list")
	}
	if tokens[1] == ")" {
		return 0, nil
	}
	depth, count := 1, 1
	for _, t := range tokens[1:] {
		switch t {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				if count > 32767 {
					return 0, fmt.Errorf("too many CALL arguments")
				}
				return uint16(count), nil
			}
		case ",":
			if depth == 1 {
				count++
			}
		}
	}
	return 0, fmt.Errorf("unterminated CALL argument list")
}
