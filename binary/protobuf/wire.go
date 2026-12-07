package protobuf

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	MaxMessageBytes = 32 << 20
	maxWireValues   = 1 << 20
)

// Values represents fields present on the wire. Repeated fields use []any and
// maps use map[any]any. Enums decode to int32 and also accept names when encoded.
type Values map[string]any

func (m *Message) Encode(values Values) ([]byte, error) {
	budget := maxWireValues
	return m.encode(values, 0, &budget)
}

func (m *Message) Decode(data []byte) (Values, error) {
	if len(data) > MaxMessageBytes {
		return nil, fmt.Errorf("protobuf: message exceeds %d bytes", MaxMessageBytes)
	}
	budget := maxWireValues
	values := Values{}
	_, err := m.decode(data, values, 0, 0, &budget)
	if err == nil {
		err = m.checkRequired(values)
	}
	if err != nil {
		return nil, fmt.Errorf("protobuf: %s: %w", m.Name, err)
	}
	return values, nil
}

func (f *field) wireType() uint64 {
	switch {
	case f.group:
		return 3
	case f.message != nil:
		return 2
	}
	switch f.kind {
	case "fixed64", "sfixed64", "double":
		return 1
	case "string", "bytes":
		return 2
	case "fixed32", "sfixed32", "float":
		return 5
	default:
		return 0
	}
}

func (m *Message) encode(values Values, depth int, budget *int) ([]byte, error) {
	if depth >= maxDepth {
		return nil, fmt.Errorf("protobuf: message nesting exceeds %d", maxDepth)
	}
	for name := range values {
		if m.byName[name] == nil {
			return nil, fmt.Errorf("protobuf: unknown field %s.%s", m.Name, name)
		}
	}
	var result []byte
	oneofs := map[string]bool{}
	for _, f := range m.fields {
		value, present := values[f.name]
		if !present {
			if f.label == "required" {
				return nil, fmt.Errorf("protobuf: missing required field %s.%s", m.Name, f.name)
			}
			continue
		}
		if f.oneof != "" {
			if oneofs[f.oneof] {
				return nil, fmt.Errorf("protobuf: multiple fields in %s.%s", m.Name, f.oneof)
			}
			oneofs[f.oneof] = true
		}
		var err error
		result, err = f.encodeField(result, value, depth, budget)
		if err != nil {
			return nil, fmt.Errorf("protobuf: field %s.%s: %w", m.Name, f.name, err)
		}
	}
	return result, nil
}

func (f *field) encodeField(out []byte, value any, depth int, budget *int) ([]byte, error) {
	tag := uint64(f.number)<<3 | f.wireType()
	switch {
	case f.mapEntry:
		entries, ok := value.(map[any]any)
		if !ok {
			return nil, fmt.Errorf("want map[any]any, got %T", value)
		}
		if len(entries) > *budget {
			return nil, fmt.Errorf("wire value limit exceeded")
		}
		// Sort by the encoded key so source-language map order never changes the
		// resulting bytes. Reject different Go keys with the same protobuf value.
		keyField := f.message.byNumber[1]
		type entry struct {
			key  string
			item Values
		}
		ordered := make([]entry, 0, len(entries))
		for key, item := range entries {
			wire, err := keyField.encodeValue(nil, key, depth, budget)
			if err != nil {
				return nil, fmt.Errorf("map key: %w", err)
			}
			ordered = append(ordered, entry{string(wire), Values{"key": key, "value": item}})
		}
		slices.SortFunc(ordered, func(a, b entry) int { return strings.Compare(a.key, b.key) })
		for i, item := range ordered {
			if i > 0 && item.key == ordered[i-1].key {
				return nil, fmt.Errorf("duplicate protobuf map key")
			}
			var err error
			out, err = f.encodeValue(binary.AppendUvarint(out, tag), item.item, depth, budget)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	case f.label == "repeated":
		items, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("want []any, got %T", value)
		}
		if f.packed && len(items) != 0 {
			var packed []byte
			for _, item := range items {
				var err error
				packed, err = f.encodeValue(packed, item, depth, budget)
				if err != nil {
					return nil, err
				}
			}
			return appendBytes(binary.AppendUvarint(out, uint64(f.number)<<3|2), packed)
		}
		for _, item := range items {
			var err error
			out, err = f.encodeValue(binary.AppendUvarint(out, tag), item, depth, budget)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	default:
		return f.encodeValue(binary.AppendUvarint(out, tag), value, depth, budget)
	}
}

func appendBytes(out, data []byte) ([]byte, error) {
	if len(data) > MaxMessageBytes-len(out)-binaryLength(uint64(len(data))) {
		return nil, fmt.Errorf("message exceeds %d bytes", MaxMessageBytes)
	}
	return append(binary.AppendUvarint(out, uint64(len(data))), data...), nil
}

func binaryLength(n uint64) int {
	var data [binary.MaxVarintLen64]byte
	return binary.PutUvarint(data[:], n)
}

func (f *field) encodeValue(out []byte, value any, depth int, budget *int) ([]byte, error) {
	*budget--
	if *budget < 0 {
		return nil, fmt.Errorf("wire value limit exceeded")
	}
	if len(out) > MaxMessageBytes {
		return nil, fmt.Errorf("message exceeds %d bytes", MaxMessageBytes)
	}
	if f.message != nil {
		var fields Values
		switch v := value.(type) {
		case Values:
			fields = v
		case map[any]any:
			fields = make(Values, len(v))
			for key, item := range v {
				name, ok := key.(string)
				if !ok {
					return nil, fmt.Errorf("message field name must be a string")
				}
				fields[name] = item
			}
		default:
			return nil, fmt.Errorf("want protobuf.Values, got %T", value)
		}
		wire, err := f.message.encode(fields, depth+1, budget)
		if err != nil {
			return nil, err
		}
		if f.group {
			closeTag := uint64(f.number)<<3 | 4
			if len(out)+len(wire)+binaryLength(closeTag) > MaxMessageBytes {
				return nil, fmt.Errorf("message exceeds %d bytes", MaxMessageBytes)
			}
			return binary.AppendUvarint(append(out, wire...), closeTag), nil
		}
		return appendBytes(out, wire)
	}
	if f.enum != nil {
		if name, ok := value.(string); ok {
			number, exists := f.enum.names[name]
			if !exists {
				return nil, fmt.Errorf("unknown enum value %q", name)
			}
			value = number
		}
	}
	if f.wireType() == 2 {
		switch v := value.(type) {
		case string:
			if f.kind == "string" && utf8.ValidString(v) {
				return appendBytes(out, []byte(v))
			}
		case []byte:
			if f.kind == "bytes" {
				return appendBytes(out, v)
			}
		}
		return nil, fmt.Errorf("want %s, got invalid %T", f.kind, value)
	}
	if len(out) > MaxMessageBytes-binary.MaxVarintLen64 {
		encoded, err := f.appendScalar(nil, value)
		if err != nil {
			return nil, err
		}
		if len(encoded) > MaxMessageBytes-len(out) {
			return nil, fmt.Errorf("message exceeds %d bytes", MaxMessageBytes)
		}
		return append(out, encoded...), nil
	}
	return f.appendScalar(out, value)
}

func (f *field) appendScalar(out []byte, value any) ([]byte, error) {
	switch f.kind {
	case "bool":
		if v, ok := value.(bool); ok {
			if v {
				return append(out, 1), nil
			}
			return append(out, 0), nil
		}
	case "float", "double":
		number, ok := value.(float64)
		if narrow, isFloat32 := value.(float32); isFloat32 {
			number, ok = float64(narrow), true
		}
		if ok {
			if f.kind == "float" {
				return binary.LittleEndian.AppendUint32(out, math.Float32bits(float32(number))), nil
			}
			return binary.LittleEndian.AppendUint64(out, math.Float64bits(number)), nil
		}
	default:
		number, negative, ok := integer(value)
		if ok && f.validInteger(number, negative) {
			switch f.kind {
			case "sint32", "sint64":
				v := int64(number)
				number = uint64(v<<1) ^ uint64(v>>63)
			}
			switch f.wireType() {
			case 1:
				return binary.LittleEndian.AppendUint64(out, number), nil
			case 5:
				return binary.LittleEndian.AppendUint32(out, uint32(number)), nil
			default:
				return binary.AppendUvarint(out, number), nil
			}
		}
	}
	kind := f.kind
	if f.enum != nil {
		kind = "enum"
	}
	return nil, fmt.Errorf("invalid %s value of type %T", kind, value)
}

func integer(value any) (number uint64, negative, ok bool) {
	switch v := value.(type) {
	case int:
		return uint64(v), v < 0, true
	case int32:
		return uint64(v), v < 0, true
	case int64:
		return uint64(v), v < 0, true
	case uint:
		return uint64(v), false, true
	case uint32:
		return uint64(v), false, true
	case uint64:
		return v, false, true
	default:
		return 0, false, false
	}
}

func (f *field) validInteger(n uint64, negative bool) bool {
	switch f.kind {
	case "uint32", "fixed32":
		return !negative && n <= math.MaxUint32
	case "uint64", "fixed64":
		return !negative
	case "int64", "sint64", "sfixed64":
		return negative || n <= math.MaxInt64
	default: // int32, sint32, sfixed32, enum
		return negative && int64(n) >= math.MinInt32 || !negative && n <= math.MaxInt32
	}
}

func takeVarint(data []byte) (uint64, []byte, error) {
	n, length := binary.Uvarint(data)
	switch {
	case length == 0:
		return 0, nil, io.ErrUnexpectedEOF
	case length < 0:
		return 0, nil, fmt.Errorf("varint overflow")
	default:
		return n, data[length:], nil
	}
}

func takeTag(data []byte) (number int, wire uint64, tail []byte, err error) {
	tag, tail, err := takeVarint(data)
	if err != nil {
		return 0, 0, nil, err
	}
	if tag>>3 == 0 || tag>>3 > maxFieldNumber || tag&7 > 5 {
		return 0, 0, nil, fmt.Errorf("invalid wire tag %#x", tag)
	}
	return int(tag >> 3), tag & 7, tail, nil
}

func takeValue(data []byte, wire uint64) (uint64, []byte, []byte, error) {
	switch wire {
	case 0:
		n, tail, err := takeVarint(data)
		return n, nil, tail, err
	case 1:
		if len(data) >= 8 {
			return binary.LittleEndian.Uint64(data), nil, data[8:], nil
		}
	case 2:
		size, tail, err := takeVarint(data)
		if err != nil {
			return 0, nil, nil, err
		}
		if size <= uint64(len(tail)) {
			return 0, tail[:int(size)], tail[int(size):], nil
		}
	case 5:
		if len(data) >= 4 {
			return uint64(binary.LittleEndian.Uint32(data)), nil, data[4:], nil
		}
	default:
		return 0, nil, nil, fmt.Errorf("unexpected wire type %d", wire)
	}
	return 0, nil, nil, io.ErrUnexpectedEOF
}

func (m *Message) decode(data []byte, values Values, group, depth int, budget *int) ([]byte, error) {
	if depth >= maxDepth {
		return nil, fmt.Errorf("message nesting exceeds %d", maxDepth)
	}
	var active map[string]string
	for len(data) != 0 {
		number, wire, tail, err := takeTag(data)
		if err != nil {
			return nil, err
		}
		if wire == 4 {
			if group == number {
				return tail, nil
			}
			return nil, fmt.Errorf("unexpected end of group %d", number)
		}
		*budget--
		if *budget < 0 {
			return nil, fmt.Errorf("wire value limit exceeded")
		}
		data = tail
		var f *field
		if m != nil {
			f = m.byNumber[number]
		}
		if f == nil || f.wireType() != wire {
			switch {
			case f != nil && f.label == "repeated" && wire == 2 && f.wireType() != 2 && !f.group:
				var packed []byte
				_, packed, data, err = takeValue(data, wire)
				if err == nil {
					err = f.decodePacked(values, packed, budget)
				}
			case wire == 3:
				data, err = (*Message)(nil).decode(data, nil, number, depth+1, budget)
			default:
				_, _, data, err = takeValue(data, wire)
			}
		} else {
			if f.oneof != "" {
				if active == nil {
					active = map[string]string{}
					for name := range values {
						if group := m.byName[name].oneof; group != "" {
							active[group] = name
						}
					}
				}
				if previous := active[f.oneof]; previous != f.name {
					delete(values, previous)
					active[f.oneof] = f.name
				}
			}
			data, err = f.decodeField(data, values, depth, budget)
		}
		if err != nil {
			return nil, fmt.Errorf("field %d: %w", number, err)
		}
	}
	if group != 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return nil, nil
}

func (f *field) decodePacked(values Values, data []byte, budget *int) error {
	items, _ := values[f.name].([]any)
	for len(data) > 0 {
		*budget--
		if *budget < 0 {
			return fmt.Errorf("wire value limit exceeded")
		}
		n, _, tail, err := takeValue(data, f.wireType())
		if err != nil {
			return err
		}
		data = tail
		items = append(items, f.scalar(n))
	}
	values[f.name] = items
	return nil
}

func (f *field) decodeField(data []byte, values Values, depth int, budget *int) ([]byte, error) {
	if f.message != nil {
		return f.decodeChild(data, values, depth, budget)
	}
	n, raw, tail, err := takeValue(data, f.wireType())
	if err != nil {
		return nil, err
	}
	var value any
	switch f.kind {
	case "string":
		if !utf8.Valid(raw) {
			return nil, fmt.Errorf("invalid UTF-8 string")
		}
		value = string(raw)
	case "bytes":
		value = slices.Clone(raw)
	default:
		value = f.scalar(n)
	}
	f.store(values, value)
	return tail, nil
}

func (f *field) decodeChild(data []byte, values Values, depth int, budget *int) ([]byte, error) {
	child, _ := values[f.name].(Values)
	if child == nil {
		child = Values{}
	}
	var tail []byte
	var err error
	if f.group {
		tail, err = f.message.decode(data, child, f.number, depth+1, budget)
	} else {
		var raw []byte
		_, raw, tail, err = takeValue(data, 2)
		if err == nil {
			_, err = f.message.decode(raw, child, 0, depth+1, budget)
		}
	}
	if err != nil {
		return nil, err
	}
	if f.mapEntry {
		key, ok := child["key"]
		if !ok {
			key = f.message.byNumber[1].zero()
		}
		value, ok := child["value"]
		if !ok {
			value = f.message.byNumber[2].zero()
		}
		entries, _ := values[f.name].(map[any]any)
		if entries == nil {
			entries = map[any]any{}
		}
		entries[key] = value
		values[f.name] = entries
	} else {
		f.store(values, child)
	}
	return tail, nil
}

func (f *field) zero() any {
	switch {
	case f.message != nil:
		return Values{}
	case f.kind == "bytes":
		return []byte{}
	case f.kind == "string":
		return ""
	default:
		return f.scalar(0)
	}
}

func (f *field) store(values Values, value any) {
	if f.label == "repeated" {
		items, _ := values[f.name].([]any)
		values[f.name] = append(items, value)
	} else {
		values[f.name] = value
	}
}

func (f *field) scalar(n uint64) any {
	switch f.kind {
	case "bool":
		return n != 0
	case "uint32", "fixed32":
		return uint32(n)
	case "uint64", "fixed64":
		return n
	case "sint32":
		v := uint32(n)
		return int32(v>>1) ^ -int32(v&1)
	case "sint64":
		return int64(n>>1) ^ -int64(n&1)
	case "int64", "sfixed64":
		return int64(n)
	case "float":
		return math.Float32frombits(uint32(n))
	case "double":
		return math.Float64frombits(n)
	default: // int32, sfixed32, enum
		return int32(n)
	}
}

func (m *Message) checkRequired(values Values) error {
	for _, f := range m.fields {
		value, exists := values[f.name]
		if !exists {
			if f.label == "required" {
				return fmt.Errorf("missing required field %s.%s", m.Name, f.name)
			}
			continue
		}
		if f.message == nil {
			continue
		}
		switch {
		case f.mapEntry:
			if itemField := f.message.byNumber[2]; itemField.message != nil {
				for _, item := range value.(map[any]any) {
					if err := itemField.message.checkRequired(item.(Values)); err != nil {
						return err
					}
				}
			}
		case f.label == "repeated":
			for _, item := range value.([]any) {
				if err := f.message.checkRequired(item.(Values)); err != nil {
					return err
				}
			}
		default:
			if err := f.message.checkRequired(value.(Values)); err != nil {
				return err
			}
		}
	}
	return nil
}
