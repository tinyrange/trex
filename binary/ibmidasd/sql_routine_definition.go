package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

// The SQL compiler stores a tokenized spelling of the compound statement in
// ROUTINE_DEFINITION. A tab in the source takes the place of the ordinary
// single blank between tokens. Literals retain their spelling and case.
var routineSQLToken = regexp.MustCompile(`^(?:[xX]'(?:[^']|'')*'|'(?:[^']|'')*'|"(?:[^"]|"")*"|[[:alpha:]_#$@][[:alnum:]_#$@]*|[0-9]+(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?|<>|<=|>=|!=|\|\||[(),;.+=*/<>:%?-])`)

func scanRoutineSQL(statement string, visit func(string, byte)) error {
	separator := byte(' ')
	for len(statement) > 0 {
		switch {
		case strings.ContainsRune(" \t\r\n", rune(statement[0])):
			if statement[0] == '\t' {
				separator = '\t'
			}
			statement = statement[1:]
			continue
		case strings.HasPrefix(statement, "/*"):
			_, tail, ok := strings.Cut(statement[2:], "*/")
			if !ok {
				return fmt.Errorf("unterminated SQL routine comment")
			}
			statement = tail
			continue
		case strings.HasPrefix(statement, "--"):
			_, statement, _ = strings.Cut(statement, "\n")
			continue
		}
		token := routineSQLToken.FindString(statement)
		if token == "" {
			return fmt.Errorf("unsupported routine definition token at %.32q", statement)
		}
		statement = statement[len(token):]
		if token[0] != '\'' && token[0] != '"' {
			if len(token) > 1 && token[1] == '\'' {
				token = "X" + token[1:]
			} else {
				token = strings.ToUpper(token)
			}
		}
		visit(token, separator)
		separator = ' '
	}
	return nil
}

func routineDefinition(statement string) ([]byte, uint16, error) {
	var definition strings.Builder
	body := false
	beginOffset := 1
	err := scanRoutineSQL(statement, func(token string, separator byte) {
		if body {
			definition.WriteByte(separator)
		} else if token == "BEGIN" {
			body = true
		} else {
			beginOffset += len(token) + 1
		}
		if body {
			definition.WriteString(token)
		}
	})
	if err != nil {
		return nil, 0, err
	}
	if !body {
		return nil, 0, nil
	}
	if beginOffset > 65535 {
		return nil, 0, fmt.Errorf("SQL declaration prefix exceeds 65535 characters")
	}
	definition.WriteByte(' ')
	units := utf16.Encode([]rune(definition.String()))
	data := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.BigEndian.PutUint16(data[2*i:], unit)
	}
	return data, uint16(beginOffset), nil
}
