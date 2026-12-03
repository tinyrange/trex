package ibmisave

import (
	"regexp"
	"strings"
)

// The RS540 save stores the text of a CHECK. Preserve quoted blanks and
// SQL precedence while converting the supported predicates to postfix.
var catalogToken = regexp.MustCompile("^[[:space:]]*(<>|>=|>|=|[0-9]+|[()]|'[^']*'|[A-Z][A-Z0-9_]*)")

type catalogTerm struct {
	field, operator, literal string
	numeric                  bool
	length                   bool
}

func catalogPostfix(expr string) ([]catalogTerm, bool) {
	var tokens []string
	for strings.TrimSpace(expr) != "" {
		match := catalogToken.FindStringSubmatch(expr)
		if match == nil || len(tokens) >= 4096 {
			return nil, false
		}
		tokens = append(tokens, match[1])
		expr = expr[len(match[0]):]
	}
	var terms []catalogTerm
	var operators []string
	pop := func() {
		i := len(operators) - 1
		terms = append(terms, catalogTerm{operator: operators[i]})
		operators = operators[:i]
	}
	operand := true
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if operand {
			if token == "(" {
				operators = append(operators, token)
				continue
			}
			length := token == "LENGTH"
			if length {
				if i+3 >= len(tokens) || tokens[i+1] != "(" || tokens[i+3] != ")" {
					return nil, false
				}
				token = tokens[i+2]
				i += 3
			}
			if i+2 >= len(tokens) {
				return nil, false
			}
			term := catalogTerm{field: token, operator: tokens[i+1], length: length}
			i += 2
			switch term.operator {
			case "IS":
				term.operator = "IS NULL"
				if tokens[i] == "NOT" {
					i++
					term.operator = "IS NOT NULL"
				}
				if i >= len(tokens) || tokens[i] != "NULL" {
					return nil, false
				}
			case "=", "<>", ">", ">=":
				value := tokens[i]
				if strings.HasPrefix(value, "'") {
					term.literal = value[1 : len(value)-1]
				} else if value[0] >= '0' && value[0] <= '9' {
					term.literal, term.numeric = value, true
				} else {
					return nil, false
				}
			default:
				return nil, false
			}
			terms = append(terms, term)
			operand = false
			continue
		}
		switch token {
		case ")":
			for len(operators) > 0 && operators[len(operators)-1] != "(" {
				pop()
			}
			if len(operators) == 0 {
				return nil, false
			}
			operators = operators[:len(operators)-1]
		case "AND", "OR":
			for len(operators) > 0 && operators[len(operators)-1] != "(" && (token == "OR" || operators[len(operators)-1] == "AND") {
				pop()
			}
			operators = append(operators, token)
			operand = true
		default:
			return nil, false
		}
	}
	if operand {
		return nil, false
	}
	for len(operators) > 0 {
		if operators[len(operators)-1] == "(" {
			return nil, false
		}
		pop()
	}
	return terms, true
}
