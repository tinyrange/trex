package ibmisave

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

var catalogComparison = regexp.MustCompile(`^([A-Z][A-Z0-9_]*) +(=|<>) +'([A-Z0-9_ ]+)'$`)

func catalogCheckExpression(entry []byte) (string, []byte, error) {
	be := binary.BigEndian
	if len(entry) < 0xc0 {
		return "", nil, fmt.Errorf("ibmi save: short catalog check")
	}
	n, group := int(be.Uint32(entry[0x84:])), int(be.Uint32(entry[9:]))
	if n < 1 || n > len(entry)-0xc0 || group < 0xc0+n || group > len(entry)-0x4a {
		return "", nil, fmt.Errorf("ibmi save: invalid catalog check expression")
	}
	// The compiled source expression may have auxiliary descriptors before
	// its terminal name group. That group declares its own extent.
	var checkName []byte
	for pos := group; pos <= len(entry)-0x4a; pos += 16 {
		end := entry[pos:]
		length := int(be.Uint32(end[8:]))
		if int(be.Uint32(end)) == len(end) && be.Uint32(end[4:]) == 10 && length >= 1 && length <= 64 && length <= len(end)-0x4a {
			if checkName != nil {
				return "", nil, fmt.Errorf("ibmi save: ambiguous catalog check name")
			}
			checkName = end[0x4a : 0x4a+length]
		}
	}
	if checkName == nil {
		return "", nil, fmt.Errorf("ibmi save: missing catalog check name")
	}
	expr, err := charmap.CodePage037.NewDecoder().String(string(entry[0xc0 : 0xc0+n]))
	if err != nil {
		return "", nil, err
	}
	return expr, checkName, nil
}

// RS540 system-catalog CHECK constraints on a fixed, non-null character
// column can operate directly on its stored bytes. The operand table names
// physical column ordinals and preserves the source order of the literals.
type catalogComparisonList struct {
	number   int
	width    uint16
	unequal  bool
	literals [][]byte
}

func catalogComparisons(expr string, layout *sqlCreatedConstraints) (*catalogComparisonList, error) {
	clauses := strings.Split(strings.TrimSpace(expr), " OR ")
	if len(clauses) > 64 {
		return nil, nil
	}
	var result catalogComparisonList
	for _, clause := range clauses {
		clause = strings.TrimSpace(clause)
		if strings.HasPrefix(clause, "(") && strings.HasSuffix(clause, ")") {
			clause = strings.TrimSpace(clause[1 : len(clause)-1])
		}
		m := catalogComparison.FindStringSubmatch(clause)
		if m == nil || (len(clauses) > 1 && m[2] != "=") {
			return nil, nil
		}
		if result.number == 0 {
			for i, col := range layout.columns {
				if textIdentifier(col[2:12]) == m[1] {
					result.number = i + 1
					break
				}
			}
		}
		if result.number == 0 {
			return nil, nil
		}
		col := layout.columns[result.number-1]
		if textIdentifier(col[2:12]) != m[1] || binary.BigEndian.Uint16(col[22:]) != 4 || col[39]&0x80 != 0 {
			return nil, nil
		}
		lit, err := charmap.CodePage037.NewEncoder().Bytes([]byte(m[3]))
		if err != nil {
			return nil, err
		}
		result.width = binary.BigEndian.Uint16(col[29:])
		if len(lit) > int(result.width) || int(result.width)*len(clauses) > 0x7ff0 {
			return nil, nil
		}
		result.unequal = m[2] == "<>"
		result.literals = append(result.literals, lit)
	}
	return &result, nil
}
