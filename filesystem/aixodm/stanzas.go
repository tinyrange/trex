package aixodm

import (
	"fmt"
	"strings"
)

// Stanzas reads quoted or unquoted attributes, retaining embedded newlines.
// Comments precede a stanza or attribute on a line of their own.
func Stanzas(text string) (map[string][]map[string]string, error) {
	out := map[string][]map[string]string{}
	var object map[string]string
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '*' || line[0] == '#' {
			continue
		}
		if !strings.Contains(line, "=") && strings.HasSuffix(line, ":") {
			name := strings.TrimSpace(strings.TrimSuffix(line, ":"))
			object = map[string]string{}
			out[name] = append(out[name], object)
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || object == nil {
			return nil, fmt.Errorf("ODM: expected an attribute on line %d: %.120q", i+1, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			var buf strings.Builder
			value = value[1:]
			innerQuote := false
			for {
				closed := false
				for j := 0; j < len(value); j++ {
					if value[j] == '"' && !innerQuote && strings.TrimSpace(value[j+1:]) == "" {
						closed = true
						break
					}
					if value[j] == '"' {
						innerQuote = !innerQuote
					}
					if value[j] == '\\' && j+1 < len(value) && (value[j+1] == '"' || value[j+1] == '\\') {
						j++
					}
					buf.WriteByte(value[j])
				}
				if closed {
					break
				}
				i++
				if i >= len(lines) {
					return nil, fmt.Errorf("ODM: unterminated value for %s", key)
				}
				buf.WriteByte('\n')
				value = strings.TrimSuffix(lines[i], "\r")
			}
			value = buf.String()
		}
		object[key] = value
	}
	return out, nil
}
