package aixodm

import (
	"fmt"
	"strings"
)

// Stanzas reads quoted or unquoted attributes, retaining embedded newlines.
// Comments precede a stanza or attribute on a line of their own. As in
// odmadd, a quoted value decodes the escapes \n, \t, \\, \" and \ooo, and a
// backslash ending a line continues the value without a newline.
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
				closed, continued := false, false
				for j := 0; j < len(value); j++ {
					if value[j] == '"' && !innerQuote && strings.TrimSpace(value[j+1:]) == "" {
						closed = true
						break
					}
					if value[j] == '"' {
						innerQuote = !innerQuote
					}
					if value[j] == '\\' {
						if j+1 == len(value) {
							continued = true
							break
						}
						switch c := value[j+1]; {
						case c == '"' || c == '\\':
							j++
						case c == 'n' || c == 't':
							buf.WriteByte(map[byte]byte{'n': '\n', 't': '\t'}[c])
							j++
							continue
						case c >= '0' && c <= '7':
							v, k := 0, j+1
							for ; k < len(value) && k < j+4 && value[k] >= '0' && value[k] <= '7'; k++ {
								v = v*8 + int(value[k]-'0')
							}
							buf.WriteByte(byte(v))
							j = k - 1
							continue
						}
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
				if !continued {
					buf.WriteByte('\n')
				}
				value = strings.TrimSuffix(lines[i], "\r")
			}
			value = buf.String()
		}
		object[key] = value
	}
	return out, nil
}
