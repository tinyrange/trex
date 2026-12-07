package protobuf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
)

// ParseJSON reads an object keyed by protobuf field names. Bytes are base64,
// integers may be quoted, and enums accept their declared names or numbers.
func (m *Message) ParseJSON(data []byte) (Values, error) {
	if len(data) > MaxMessageBytes {
		return nil, fmt.Errorf("protobuf: JSON input exceeds %d bytes", MaxMessageBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, fmt.Errorf("protobuf: expected a JSON object: %w", err)
	}
	if object == nil {
		return nil, fmt.Errorf("protobuf: expected a JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("protobuf: unexpected content after JSON object")
	}
	return m.jsonObject(object, 0)
}

func (m *Message) jsonObject(object map[string]any, depth int) (Values, error) {
	if depth >= maxDepth {
		return nil, fmt.Errorf("protobuf: JSON nesting exceeds %d", maxDepth)
	}
	values := make(Values, len(object))
	for name, value := range object {
		f := m.byName[name]
		if f == nil {
			return nil, fmt.Errorf("protobuf: unknown field %s.%s", m.Name, name)
		}
		converted, err := f.jsonField(value, depth)
		if err != nil {
			return nil, fmt.Errorf("protobuf: field %s.%s: %w", m.Name, name, err)
		}
		values[name] = converted
	}
	if err := m.checkRequired(values); err != nil {
		return nil, fmt.Errorf("protobuf: %s: %w", m.Name, err)
	}
	return values, nil
}

func (f *field) jsonField(value any, depth int) (any, error) {
	if f.mapEntry {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected a JSON object")
		}
		items := make(map[any]any, len(object))
		keyField, valueField := f.message.byNumber[1], f.message.byNumber[2]
		for key, value := range object {
			var k any
			var err error
			if keyField.kind == "bool" {
				k, err = strconv.ParseBool(key)
				if key != "true" && key != "false" {
					return nil, fmt.Errorf("invalid boolean map key %q", key)
				}
			} else {
				k, err = keyField.jsonValue(key, depth)
			}
			if err != nil {
				return nil, fmt.Errorf("map key %q: %w", key, err)
			}
			if _, duplicate := items[k]; duplicate {
				return nil, fmt.Errorf("duplicate map key %q", key)
			}
			item, err := valueField.jsonValue(value, depth)
			if err != nil {
				return nil, fmt.Errorf("map value for %q: %w", key, err)
			}
			items[k] = item
		}
		return items, nil
	}
	if f.label == "repeated" {
		items, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("expected a JSON array")
		}
		for i, item := range items {
			v, err := f.jsonValue(item, depth)
			if err != nil {
				return nil, fmt.Errorf("item %d: %w", i, err)
			}
			items[i] = v
		}
		return items, nil
	}
	return f.jsonValue(value, depth)
}

func (f *field) jsonValue(value any, depth int) (any, error) {
	if f.message != nil {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected a JSON object")
		}
		return f.message.jsonObject(object, depth+1)
	}
	switch f.kind {
	case "string":
		if value, ok := value.(string); ok {
			return value, nil
		}
		return nil, fmt.Errorf("expected a JSON string")
	case "bytes":
		if value, ok := value.(string); ok {
			return base64.StdEncoding.DecodeString(value)
		}
		return nil, fmt.Errorf("expected a base64 string")
	case "bool":
		if value, ok := value.(bool); ok {
			return value, nil
		}
		return nil, fmt.Errorf("expected a JSON boolean")
	case "double", "float":
		switch v := value.(type) {
		case json.Number:
			return v.Float64()
		case string:
			switch v {
			case "Infinity":
				return math.Inf(1), nil
			case "-Infinity":
				return math.Inf(-1), nil
			case "NaN":
				return math.NaN(), nil
			}
		}
		return nil, fmt.Errorf("expected a JSON number")
	}

	var token string
	switch v := value.(type) {
	case string:
		if f.enum != nil {
			if _, known := f.enum.names[v]; known {
				return v, nil
			}
		}
		token = v
	case json.Number:
		token = string(v)
	default:
		return nil, fmt.Errorf("expected an integer")
	}
	if f.kind == "uint32" || f.kind == "uint64" || f.kind == "fixed32" || f.kind == "fixed64" {
		return strconv.ParseUint(token, 10, 64)
	}
	return strconv.ParseInt(token, 10, 64)
}

// MarshalJSON formats decoded fields with protobuf field names. Bytes use
// base64, map keys are strings, and integers retain their original precision.
func MarshalJSON(values Values) ([]byte, error) {
	return json.MarshalIndent(jsonCompatible(values), "", "  ")
}

func jsonCompatible(value any) any {
	switch v := value.(type) {
	case Values:
		object := make(map[string]any, len(v))
		for key, item := range v {
			object[key] = jsonCompatible(item)
		}
		return object
	case map[any]any:
		object := make(map[string]any, len(v))
		for key, item := range v {
			object[fmt.Sprint(key)] = jsonCompatible(item)
		}
		return object
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = jsonCompatible(item)
		}
		return items
	case float32:
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return jsonCompatible(float64(v))
		}
	case float64:
		switch {
		case math.IsNaN(v):
			return "NaN"
		case math.IsInf(v, 1):
			return "Infinity"
		case math.IsInf(v, -1):
			return "-Infinity"
		}
	}
	return value
}
