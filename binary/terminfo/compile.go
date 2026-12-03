package terminfo

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

type Entry struct {
	Names []string
	Data  []byte
}
type definition struct {
	names, body string
	aliases     []string
	values      map[string]string
	active      bool
}

func fields(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '^' {
			i++
			continue
		}
		if s[i] == ',' {
			out = append(out, strings.TrimLeft(s[start:i], " \t\r\n"))
			start = i + 1
		}
	}
	return append(out, strings.TrimLeft(s[start:], " \t\r\n"))
}

func unescape(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i+1 < len(s) && (c == '^' || c == '\\') {
			i++
			d := s[i]
			switch {
			case c == '^':
				if d == '?' {
					c = 127
				} else {
					c = d & 31
				}
			case d >= '0' && d <= '7':
				v := int(d - '0')
				for j := 1; j < 3 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7'; j++ {
					i++
					v = v*8 + int(s[i]-'0')
				}
				c = byte(v)
			default:
				c = d
				switch d {
				case 'e', 'E':
					c = 27
				case 'n', 'l':
					c = 10
				case 'r':
					c = 13
				case 't':
					c = 9
				case 'b':
					c = 8
				case 'f':
					c = 12
				case 's':
					c = 32
				}
			}
		}
		if c == 0 {
			c = 128
		}
		out = append(out, c)
	}
	return out
}

// Compile resolves use= inheritance before materializing the three arrays in
// the target ABI's order. Multiple names in an entry denote the same inode.
func Compile(layout Layout, sources []string) ([]Entry, error) {
	var defs []*definition
	index := map[string]*definition{}
	for _, source := range sources {
		var current *definition
		var body strings.Builder
		for _, line := range strings.Split(source, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if line[0] != ' ' && line[0] != '\t' {
				if current != nil {
					current.body = body.String()
					body.Reset()
				}
				names, rest, ok := strings.Cut(t, ",")
				if !ok {
					return nil, fmt.Errorf("terminfo: malformed entry %.80q", t)
				}
				current = &definition{names: names}
				parts := strings.Split(names, "|")
				for i, name := range parts {
					if i == len(parts)-1 && len(parts) > 1 && (name == "" || strings.ContainsAny(name, " /")) {
						break
					}
					if name == "" || strings.ContainsAny(name, "/\x00") {
						return nil, fmt.Errorf("terminfo: invalid terminal name %q", name)
					}
					current.aliases = append(current.aliases, name)
					index[name] = current
				}
				defs = append(defs, current)
				body.WriteString(rest)
			} else if current != nil {
				body.WriteString(t)
			}
		}
		if current != nil {
			current.body = body.String()
		}
	}
	var resolve func(*definition) error
	resolve = func(d *definition) error {
		if d.values != nil {
			return nil
		}
		if d.active {
			return fmt.Errorf("terminfo: inheritance loop at %s", d.names)
		}
		d.active = true
		v := map[string]string{}
		for _, f := range fields(d.body) {
			if f == "" || f[0] == '.' {
				continue
			}
			if name, ok := strings.CutPrefix(f, "use="); ok {
				parent := index[name]
				if parent == nil {
					return fmt.Errorf("terminfo: %s requires %s", d.names, name)
				}
				if err := resolve(parent); err != nil {
					return err
				}
				for k, a := range parent.values {
					if _, exists := v[k]; !exists {
						v[k] = a
					}
				}
				continue
			}
			n := strings.IndexAny(f, "#=@")
			key, value := f, ""
			if n >= 0 {
				key, value = f[:n], f[n:]
			}
			if _, exists := v[key]; !exists || value == "@" {
				v[key] = value
			}
		}
		d.active = false
		d.values = v
		return nil
	}
	var entries []Entry
	le := binary.LittleEndian
	for _, d := range defs {
		if err := resolve(d); err != nil {
			return nil, err
		}
		out := make([]byte, 12)
		le.PutUint16(out, 0x11a)
		le.PutUint16(out[2:], uint16(len(d.names)+1))
		for k, caps := range layout {
			le.PutUint16(out[4+k*2:], uint16(len(caps)))
		}
		out = append(out, d.names...)
		out = append(out, 0)
		plus := strings.Contains(d.aliases[0], "+")
		for _, name := range layout[0] {
			v, ok := d.values[name]
			b := byte(0)
			if ok && v == "" {
				b = 1
			} else if plus && v == "@" {
				b = 2
			}
			out = append(out, b)
		}
		if len(out)%2 != 0 {
			out = append(out, 0)
		}
		pool := append([]byte(d.names), 0)
		for kind := 1; kind <= 2; kind++ {
			for _, name := range layout[kind] {
				value, ok := d.values[name]
				n := uint16(0xffff)
				switch {
				case !ok:
				case value == "@":
					if plus {
						n = 0xfffe
					}
				case kind == 1 && strings.HasPrefix(value, "#"):
					v, err := strconv.ParseUint(value[1:], 0, 16)
					if err != nil {
						return nil, fmt.Errorf("terminfo: %s %s%s: %w", d.names, name, value, err)
					}
					n = uint16(v)
				case kind == 2 && strings.HasPrefix(value, "="):
					n = uint16(len(pool))
					pool = append(pool, unescape(value[1:])...)
					pool = append(pool, 0)
				}
				out = le.AppendUint16(out, n)
			}
		}
		if len(pool) >= 65534 || len(d.names) >= 65535 {
			return nil, fmt.Errorf("terminfo: entry too large")
		}
		le.PutUint16(out[10:], uint16(len(pool)))
		out = append(out, pool...)
		var aliases []string
		for _, name := range d.aliases {
			if index[name] == d {
				aliases = append(aliases, name)
			}
		}
		if len(aliases) > 0 {
			entries = append(entries, Entry{aliases, out})
		}
	}
	return entries, nil
}
