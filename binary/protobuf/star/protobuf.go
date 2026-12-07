// Package star exposes the native protobuf compiler to Starlark.
package star

import (
	"bytes"
	"fmt"

	"github.com/tinyrange/trex/binary/protobuf"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

const maxValueDepth = 100

func Builtins() starlark.StringDict {
	return starlark.StringDict{"compile": starlark.NewBuiltin("compile", compile)}
}

func compile(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var files *starlark.Dict
	if err := starlark.UnpackArgs("protobuf.compile", args, kwargs, "files", &files); err != nil {
		return nil, err
	}
	sources := make(map[string]storage.Reader, files.Len())
	for _, entry := range files.Items() {
		name, ok := starlark.AsString(entry[0])
		if !ok {
			return nil, fmt.Errorf("protobuf.compile: expected a string file name")
		}
		switch file := entry[1].(type) {
		case storage.Reader:
			sources[name] = file
		case starlark.String:
			sources[name] = bytes.NewReader([]byte(file))
		case starlark.Bytes:
			sources[name] = bytes.NewReader([]byte(file))
		default:
			return nil, fmt.Errorf("protobuf.compile: %q: expected file, string, or bytes, got %s", name, file.Type())
		}
	}
	schema, err := protobuf.Compile(sources)
	if err != nil {
		return nil, err
	}
	return &Schema{schema}, nil
}

type Schema struct{ schema *protobuf.Schema }

func (s *Schema) LookupMethod(name string) (*protobuf.Method, bool) { return s.schema.Method(name) }

func (*Schema) String() string        { return "<protobuf_schema>" }
func (*Schema) Type() string          { return "protobuf_schema" }
func (*Schema) Freeze()               {}
func (*Schema) Truth() starlark.Bool  { return starlark.True }
func (*Schema) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable: protobuf_schema") }
func (*Schema) AttrNames() []string   { return []string{"message", "method"} }

func (s *Schema) Attr(name string) (starlark.Value, error) {
	switch name {
	case "message":
		return starlark.NewBuiltin("message", s.message), nil
	case "method":
		return starlark.NewBuiltin("method", s.method), nil
	default:
		return nil, nil
	}
}

func (s *Schema) message(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs("message", args, kwargs, "name", &name); err != nil {
		return nil, err
	}
	descriptor, ok := s.schema.Message(name)
	if !ok {
		return nil, fmt.Errorf("protobuf: unknown message %q", name)
	}
	return message(descriptor), nil
}

func (s *Schema) method(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs("method", args, kwargs, "name", &name); err != nil {
		return nil, err
	}
	method, ok := s.schema.Method(name)
	if !ok {
		return nil, fmt.Errorf("protobuf: unknown method %q", name)
	}
	return starlarkstruct.FromStringDict(starlark.String("protobuf_method"), starlark.StringDict{
		"name": starlark.String(method.Name), "input": message(method.Input), "output": message(method.Output),
		"client_streaming": starlark.Bool(method.ClientStreaming), "server_streaming": starlark.Bool(method.ServerStreaming),
	}), nil
}

func message(descriptor *protobuf.Message) starlark.Value {
	encode := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var fields *starlark.Dict
		if err := starlark.UnpackArgs("encode", args, kwargs, "fields", &fields); err != nil {
			return nil, err
		}
		values, err := FromDict(fields)
		if err != nil {
			return nil, err
		}
		wire, err := descriptor.Encode(values)
		if err != nil {
			return nil, err
		}
		return starlark.Bytes(wire), nil
	}
	decode := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var source starlark.Value
		if err := starlark.UnpackArgs("decode", args, kwargs, "data", &source); err != nil {
			return nil, err
		}
		wire, err := starfile.BytesForValue(source, protobuf.MaxMessageBytes)
		if err != nil {
			return nil, err
		}
		values, err := descriptor.Decode(wire)
		if err != nil {
			return nil, err
		}
		return ToValue(values)
	}
	return starlarkstruct.FromStringDict(starlark.String("protobuf_message"), starlark.StringDict{
		"name": starlark.String(descriptor.Name), "encode": starlark.NewBuiltin("encode", encode), "decode": starlark.NewBuiltin("decode", decode),
	})
}

func FromDict(fields *starlark.Dict) (protobuf.Values, error) {
	budget := 1 << 20
	values := make(protobuf.Values, fields.Len())
	for _, item := range fields.Items() {
		name, ok := starlark.AsString(item[0])
		if !ok {
			return nil, fmt.Errorf("protobuf: field name must be a string")
		}
		value, err := fromValue(item[1], 0, &budget)
		if err != nil {
			return nil, fmt.Errorf("protobuf: %s: %w", name, err)
		}
		values[name] = value
	}
	return values, nil
}

func fromValue(value starlark.Value, depth int, budget *int) (any, error) {
	*budget--
	if depth == maxValueDepth || *budget < 0 {
		return nil, fmt.Errorf("value nesting or size limit exceeded")
	}
	switch v := value.(type) {
	case starlark.String:
		return string(v), nil
	case starlark.Bytes:
		return []byte(v), nil
	case starlark.Int:
		if n, ok := v.Int64(); ok {
			return n, nil
		}
		if n, ok := v.Uint64(); ok {
			return n, nil
		}
		return nil, fmt.Errorf("integer is outside the protobuf range")
	case starlark.Float:
		return float64(v), nil
	case starlark.Bool:
		return bool(v), nil
	case *starlark.Dict:
		items := make(map[any]any, v.Len())
		for _, entry := range v.Items() {
			key, err := fromValue(entry[0], depth+1, budget)
			if err != nil {
				return nil, err
			}
			switch key.(type) {
			case string, bool, int64, uint64:
			default:
				return nil, fmt.Errorf("protobuf map key must be a string, bool, or integer")
			}
			item, err := fromValue(entry[1], depth+1, budget)
			if err != nil {
				return nil, err
			}
			items[key] = item
		}
		return items, nil
	case *starlark.List, starlark.Tuple:
		sequence := v.(starlark.Indexable)
		if sequence.Len() > *budget {
			return nil, fmt.Errorf("value size limit exceeded")
		}
		list := make([]any, sequence.Len())
		for i := range list {
			item, err := fromValue(sequence.Index(i), depth+1, budget)
			if err != nil {
				return nil, err
			}
			list[i] = item
		}
		return list, nil
	default:
		return nil, fmt.Errorf("unsupported value type %s", v.Type())
	}
}

func ToValue(value any) (starlark.Value, error) {
	switch v := value.(type) {
	case string:
		return starlark.String(v), nil
	case []byte:
		return starlark.Bytes(v), nil
	case int32:
		return starlark.MakeInt64(int64(v)), nil
	case int64:
		return starlark.MakeInt64(v), nil
	case uint32:
		return starlark.MakeUint64(uint64(v)), nil
	case uint64:
		return starlark.MakeUint64(v), nil
	case float32:
		return starlark.Float(v), nil
	case float64:
		return starlark.Float(v), nil
	case bool:
		return starlark.Bool(v), nil
	case protobuf.Values:
		items := starlark.NewDict(len(v))
		for key, item := range v {
			output, err := ToValue(item)
			if err != nil {
				return nil, err
			}
			if err := items.SetKey(starlark.String(key), output); err != nil {
				return nil, err
			}
		}
		return items, nil
	case map[any]any:
		items := starlark.NewDict(len(v))
		for key, item := range v {
			k, err := ToValue(key)
			if err != nil {
				return nil, err
			}
			output, err := ToValue(item)
			if err != nil {
				return nil, err
			}
			if err := items.SetKey(k, output); err != nil {
				return nil, err
			}
		}
		return items, nil
	case []any:
		items := make([]starlark.Value, len(v))
		for i, item := range v {
			output, err := ToValue(item)
			if err != nil {
				return nil, err
			}
			items[i] = output
		}
		return starlark.NewList(items), nil
	default:
		return nil, fmt.Errorf("protobuf: unsupported decoded type %T", value)
	}
}
