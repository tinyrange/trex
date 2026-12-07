package protobuf

import (
	"fmt"
	"strconv"
	"strings"
)

type parseError string

func (e parseError) Error() string { return string(e) }

type parser struct {
	c     *compiler
	file  *sourceFile
	input string
	line  int
	token string
	depth int
}

func (p *parser) fail(format string, args ...any) {
	panic(parseError(fmt.Sprintf("%s:%d: %s", p.file.path, p.line, fmt.Sprintf(format, args...))))
}

func identStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) next() {
	for len(p.input) > 0 {
		switch {
		case strings.HasPrefix(p.input, "//"):
			end := strings.IndexByte(p.input, '\n')
			if end < 0 {
				p.input = ""
				break
			}
			p.input = p.input[end:]
		case strings.HasPrefix(p.input, "/*"):
			end := strings.Index(p.input[2:], "*/")
			if end < 0 {
				p.fail("unterminated comment")
			}
			p.line += strings.Count(p.input[:end+4], "\n")
			p.input = p.input[end+4:]
		case strings.ContainsRune(" \r\t\n\f\v", rune(p.input[0])):
			if p.input[0] == '\n' {
				p.line++
			}
			p.input = p.input[1:]
		default:
			p.scanToken()
			return
		}
	}
	p.token = ""
}

func (p *parser) scanToken() {
	input := p.input
	end := 1
	switch {
	case identStart(input[0]) || digit(input[0]):
		for end < len(input) && (identStart(input[end]) || digit(input[end])) {
			end++
		}
	case input[0] == '"' || input[0] == '\'':
		for end < len(input) {
			c := input[end]
			end++
			if c == input[0] {
				p.token, p.input = input[:end], input[end:]
				return
			}
			if c == '\\' && end < len(input) {
				c = input[end]
				end++
			}
			if c == '\n' || c == '\r' {
				break
			}
		}
		p.fail("unterminated string")
	}
	p.token, p.input = input[:end], input[end:]
}

func (p *parser) take(token string) bool {
	if p.token != token {
		return false
	}
	p.next()
	return true
}

func (p *parser) want(token string) {
	if !p.take(token) {
		p.fail("expected %q, got %q", token, p.token)
	}
}

func (p *parser) identifier() string {
	value := p.token
	if value == "" || !identStart(value[0]) {
		p.fail("expected identifier, got %q", value)
	}
	p.next()
	return value
}

func (p *parser) qualified() string {
	name := ""
	if p.take(".") {
		name = "."
	}
	name += p.identifier()
	for p.take(".") {
		name += "." + p.identifier()
	}
	return name
}

func (p *parser) quoted() bool {
	return p.token != "" && (p.token[0] == '"' || p.token[0] == '\'')
}

func (p *parser) string() string {
	var value strings.Builder
	if !p.quoted() {
		p.fail("expected string, got %q", p.token)
	}
	for p.quoted() {
		raw := p.token[1 : len(p.token)-1]
		for len(raw) > 0 {
			if raw[0] != '\\' {
				value.WriteByte(raw[0])
				raw = raw[1:]
				continue
			}
			if len(raw) >= 2 && (raw[1] == '"' || raw[1] == '\'' || raw[1] == '?') {
				value.WriteByte(raw[1])
				raw = raw[2:]
				continue
			}
			if strings.HasPrefix(raw, "\\X") {
				raw = "\\x" + raw[2:]
			}
			if strings.HasPrefix(raw, "\\x") || len(raw) >= 2 && raw[1] >= '0' && raw[1] <= '7' {
				end, base := 2, 16
				if raw[1] != 'x' {
					end, base = 1, 8
				}
				last := end + 2
				if base == 8 {
					last++
				}
				digits := end
				for end < len(raw) && end < last {
					if _, err := strconv.ParseUint(raw[end:end+1], base, 8); err != nil {
						break
					}
					end++
				}
				n, err := strconv.ParseUint(raw[digits:end], base, 8)
				if err != nil {
					p.fail("invalid byte escape")
				}
				value.WriteByte(byte(n))
				raw = raw[end:]
				continue
			}
			r, wide, tail, err := strconv.UnquoteChar(raw, 0)
			if err != nil {
				p.fail("invalid string escape")
			}
			if wide {
				value.WriteRune(r)
			} else {
				value.WriteByte(byte(r))
			}
			raw = tail
		}
		p.next()
	}
	return value.String()
}

func (p *parser) number() int {
	sign := ""
	if p.take("-") {
		sign = "-"
	}
	value := p.token
	n, err := strconv.ParseInt(sign+value, 0, 32)
	if value == "" || !digit(value[0]) || err != nil || strings.Contains(value, "_") ||
		strings.HasPrefix(strings.ToLower(value), "0b") || strings.HasPrefix(strings.ToLower(value), "0o") {
		p.fail("invalid integer %q", sign+value)
	}
	p.next()
	return int(n)
}

func fullName(scope, name string) string {
	if scope == "" {
		return name
	}
	return scope + "." + name
}

func (p *parser) declare(name string) {
	if p.c.symbols[name] {
		p.fail("duplicate declaration %q", name)
	}
	p.c.symbols[name] = true
}

func (p *parser) parseFile() {
	if p.take("syntax") {
		p.want("=")
		switch syntax := p.string(); syntax {
		case "proto2":
		case "proto3":
			p.file.proto3 = true
		default:
			p.fail("unsupported syntax %q", syntax)
		}
		p.want(";")
	}
	// A package applies to the whole file, including declarations preceding it.
	header := *p
	for p.token != "" {
		if p.take("package") {
			if p.file.pkg != "" {
				p.fail("duplicate package declaration")
			}
			p.file.pkg = p.qualified()
			if strings.HasPrefix(p.file.pkg, ".") {
				p.fail("package name must be relative")
			}
			p.want(";")
		} else {
			switch p.token {
			case "{":
				p.skipBlock("}")
			case "[", "<", "(":
				p.skipValue()
			default:
				p.next()
			}
		}
	}
	*p = header
	for p.token != "" {
		switch {
		case p.take(";"):
		case p.take("package"):
			p.qualified()
			p.want(";")
		case p.take("import"):
			imp := fileImport{public: p.take("public")}
			if !imp.public {
				imp.weak = p.take("weak")
			}
			name := p.string()
			if _, exists := p.file.imports[name]; exists {
				p.fail("duplicate import %q", name)
			}
			p.file.imports[name] = imp
			p.want(";")
		case p.take("option"):
			p.skipOption()
		case p.take("message"):
			p.parseMessage(p.file.pkg)
		case p.take("enum"):
			p.parseEnum(p.file.pkg)
		case p.take("service"):
			p.parseService()
		case p.take("extend"):
			p.parseExtend(p.file.pkg)
		default:
			p.fail("unexpected file declaration %q", p.token)
		}
	}
}

// Options do not affect binary encoding except for packed fields and the
// legacy MessageSet wire format, which is checked explicitly.
func (p *parser) skipOption() {
	for !p.take(";") {
		p.skipValue()
	}
}

func (p *parser) skipBlock(close string) {
	p.next()
	p.depth++
	if p.depth > maxDepth {
		p.fail("declaration nesting exceeds %d", maxDepth)
	}
	for !p.take(close) {
		p.skipValue()
	}
	p.depth--
}

func (p *parser) skipValue() {
	switch p.token {
	case "{":
		p.skipBlock("}")
	case "[":
		p.skipBlock("]")
	case "(":
		p.skipBlock(")")
	case "<":
		p.skipBlock(">")
	case "", "}", "]", ")", ">":
		p.fail("unexpected token %q", p.token)
	default:
		p.next()
	}
}

func (p *parser) newMessage(name string) *Message {
	p.declare(name)
	msg := &Message{
		Name: name, file: p.file, byNumber: map[int]*field{}, byName: map[string]*field{},
		reservedIDs: map[string]bool{},
	}
	p.c.messages[name] = msg
	return msg
}

func (p *parser) parseMessage(scope string) {
	msg := p.newMessage(fullName(scope, p.identifier()))
	p.parseMessageBody(msg)
}

func (p *parser) parseMessageBody(msg *Message) {
	p.want("{")
	p.depth++
	if p.depth > maxDepth {
		p.fail("declaration nesting exceeds %d", maxDepth)
	}
	oneofs := map[string]bool{}
	for !p.take("}") {
		switch {
		case p.take(";"):
		case p.take("message"):
			p.parseMessage(msg.Name)
		case p.take("enum"):
			p.parseEnum(msg.Name)
		case p.take("option"):
			if p.take("message_set_wire_format") {
				p.want("=")
				if p.take("true") {
					p.fail("MessageSet wire format is unsupported")
				}
				p.want("false")
				p.want(";")
			} else {
				p.skipOption()
			}
		case p.take("reserved"):
			if p.quoted() {
				for {
					msg.reservedIDs[p.string()] = true
					if !p.take(",") {
						break
					}
				}
				p.want(";")
			} else {
				msg.reserved = append(msg.reserved, p.parseRanges(maxFieldNumber)...)
			}
		case p.take("extensions"):
			if p.file.proto3 {
				p.fail("extension ranges require proto2")
			}
			msg.extensions = append(msg.extensions, p.parseRanges(maxFieldNumber)...)
		case p.take("extend"):
			p.parseExtend(msg.Name)
		case p.take("oneof"):
			name := p.identifier()
			if oneofs[name] {
				p.fail("duplicate oneof %q", name)
			}
			oneofs[name] = true
			p.want("{")
			for !p.take("}") {
				if p.take("option") {
					p.skipOption()
				} else if !p.take(";") {
					p.addField(msg, p.parseField(msg.Name, name, false))
				}
			}
		default:
			p.addField(msg, p.parseField(msg.Name, "", false))
		}
	}
	for _, f := range msg.fields {
		if msg.reservedIDs[f.name] || inRanges(msg.reserved, f.number) || inRanges(msg.extensions, f.number) || oneofs[f.name] {
			p.fail("field %s.%s conflicts with a reserved name, range, extension range, or oneof", msg.Name, f.name)
		}
	}
	p.depth--
}

func (p *parser) parseRanges(maximum int) []numberRange {
	ranges := []numberRange{}
	for {
		first := p.number()
		last := first
		if p.take("to") {
			if p.take("max") {
				last = maximum
			} else {
				last = p.number()
			}
		}
		if first > last || last > maximum || maximum == maxFieldNumber && first <= 0 {
			p.fail("invalid range %d to %d", first, last)
		}
		ranges = append(ranges, numberRange{first, last})
		if !p.take(",") {
			break
		}
	}
	p.want(";")
	return ranges
}

func inRanges(ranges []numberRange, number int) bool {
	for _, interval := range ranges {
		if number >= interval.first && number <= interval.last {
			return true
		}
	}
	return false
}

func (p *parser) addField(msg *Message, f *field) {
	if msg.byNumber[f.number] != nil || msg.byName[f.name] != nil {
		p.fail("duplicate field %s.%s or field number %d", msg.Name, f.name, f.number)
	}
	msg.byNumber[f.number], msg.byName[f.name] = f, f
	msg.fields = append(msg.fields, f)
}

func (p *parser) parseField(scope, oneof string, extension bool) *field {
	f := &field{oneof: oneof}
	switch p.token {
	case "optional", "required", "repeated":
		f.label = p.token
		p.next()
	}
	switch {
	case oneof != "" && f.label != "":
		p.fail("oneof field cannot carry a label")
	case p.file.proto3 && f.label == "required":
		p.fail("required field requires proto2")
	case extension && f.label == "required":
		p.fail("extension fields cannot be required")
	}

	var mapKey, mapValue string
	typeName := p.qualified()
	switch typeName {
	case "group":
		if p.file.proto3 || f.label == "" || oneof != "" {
			p.fail("group requires a labeled proto2 field")
		}
		f.group = true
	case "map":
		if oneof != "" || f.label != "" || extension {
			p.fail("map field cannot carry a label, belong to a oneof, or be an extension")
		}
		p.want("<")
		mapKey = p.identifier()
		p.want(",")
		mapValue = p.qualified()
		p.want(">")
		switch mapKey {
		case "int32", "int64", "uint32", "uint64", "sint32", "sint64",
			"fixed32", "fixed64", "sfixed32", "sfixed64", "string", "bool":
		default:
			p.fail("invalid map key type %q", mapKey)
		}
		f.mapEntry = true
		f.label = "repeated"
	default:
		if !p.file.proto3 && f.label == "" && oneof == "" {
			p.fail("proto2 field requires a label")
		}
	}

	f.name = p.identifier()
	p.want("=")
	f.number = p.number()
	if f.number <= 0 || f.number > maxFieldNumber || f.number >= 19000 && f.number <= 19999 {
		p.fail("invalid field number %d", f.number)
	}
	if p.take("[") {
		for {
			if p.take("packed") {
				p.want("=")
				packed := p.take("true")
				if !packed {
					p.want("false")
				}
				f.packedOption = &packed
			} else {
				for p.token != "," && p.token != "]" {
					p.skipValue()
				}
			}
			if !p.take(",") {
				break
			}
		}
		p.want("]")
	}

	switch {
	case f.group:
		if f.name[0] < 'A' || f.name[0] > 'Z' {
			p.fail("group name must start with an uppercase letter")
		}
		f.message = p.newMessage(fullName(scope, f.name))
		f.name = strings.ToLower(f.name)
		p.parseMessageBody(f.message)
		p.take(";")
	case f.mapEntry:
		entry := &Message{Name: fullName(scope, f.name), file: p.file, byNumber: map[int]*field{}, byName: map[string]*field{}}
		key, value := &field{name: "key", number: 1}, &field{name: "value", number: 2}
		p.addField(entry, key)
		p.addField(entry, value)
		p.linkField(scope, mapKey, key)
		p.linkField(scope, mapValue, value)
		f.message = entry
		p.want(";")
	default:
		p.linkField(scope, typeName, f)
		p.want(";")
	}
	if f.message != nil && f.packedOption != nil {
		p.fail("packed option requires a repeated numeric, bool, or enum field")
	}
	return f
}

func (p *parser) linkField(scope, typeName string, f *field) {
	check := *p
	p.c.pending = append(p.c.pending, func() {
		switch typeName {
		case "int32", "int64", "uint32", "uint64", "sint32", "sint64",
			"fixed32", "fixed64", "sfixed32", "sfixed64", "float", "double", "string", "bytes", "bool":
			f.kind = typeName
		default:
			f.message, f.enum = check.c.resolve(check.file, scope, typeName)
			if f.message == nil && f.enum == nil {
				check.fail("unknown field type %q in %s", typeName, scope)
			}
		}
		packable := f.wireType() == 0 || f.wireType() == 1 || f.wireType() == 5
		f.packed = check.file.proto3 && f.label == "repeated" && packable
		if f.packedOption != nil {
			if f.label != "repeated" || !packable {
				check.fail("packed option requires a repeated numeric, bool, or enum field")
			}
			f.packed = *f.packedOption
		}
	})
}

func (p *parser) parseExtend(scope string) {
	if p.file.proto3 {
		p.fail("extend requires proto2")
	}
	target := p.qualified()
	p.want("{")
	for !p.take("}") {
		if p.take(";") {
			continue
		}
		f := p.parseField(scope, "", true)
		full := fullName(scope, f.name)
		p.declare(full)
		f.name = "[" + full + "]"
		check := *p
		p.c.extenders = append(p.c.extenders, func() {
			msg, _ := check.c.resolve(check.file, scope, target)
			if msg == nil || !inRanges(msg.extensions, f.number) || inRanges(msg.reserved, f.number) {
				check.fail("extension %s is outside the allowed ranges of %q", full, target)
			}
			check.addField(msg, f)
		})
	}
}

func (p *parser) parseEnum(scope string) {
	name := fullName(scope, p.identifier())
	p.declare(name)
	e := &Enum{file: p.file, names: map[string]int32{}}
	p.c.enums[name] = e
	p.want("{")
	for !p.take("}") {
		switch {
		case p.take(";"):
		case p.take("option"), p.take("reserved"):
			p.skipOption()
		default:
			value := p.identifier()
			p.want("=")
			number := int32(p.number())
			if len(e.names) == 0 && p.file.proto3 && number != 0 {
				p.fail("first proto3 enum value must be zero")
			}
			if _, exists := e.names[value]; exists {
				p.fail("duplicate enum value %q", value)
			}
			e.names[value] = number
			if p.token == "[" {
				p.skipBlock("]")
			}
			p.want(";")
		}
	}
	if len(e.names) == 0 {
		p.fail("enum %q has no values", name)
	}
}

func (p *parser) parseService() {
	service := fullName(p.file.pkg, p.identifier())
	p.declare(service)
	p.want("{")
	for !p.take("}") {
		switch {
		case p.take(";"):
		case p.take("option"):
			p.skipOption()
		default:
			p.want("rpc")
			name := fullName(service, p.identifier())
			p.declare(name)
			m := &Method{Name: name}
			p.want("(")
			m.ClientStreaming = p.take("stream")
			request := p.qualified()
			p.want(")")
			p.want("returns")
			p.want("(")
			m.ServerStreaming = p.take("stream")
			response := p.qualified()
			p.want(")")
			if !p.take(";") {
				if p.token != "{" {
					p.fail("expected RPC options block or ';'")
				}
				p.skipBlock("}")
			}
			check := *p
			p.c.methods[name] = m
			p.c.pending = append(p.c.pending, func() {
				m.Input, _ = check.c.resolve(check.file, check.file.pkg, request)
				m.Output, _ = check.c.resolve(check.file, check.file.pkg, response)
				if m.Input == nil || m.Output == nil {
					check.fail("unknown message type in RPC %q (%s, %s)", name, request, response)
				}
			})
		}
	}
}
