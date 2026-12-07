package protobuf

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/tinyrange/trex/storage"
)

func compileTest(t *testing.T, input map[string]string) *Schema {
	t.Helper()
	files := map[string]storage.Reader{}
	for path, text := range input {
		files[path] = strings.NewReader(text)
	}
	schema, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestProto3Wire(t *testing.T) {
	s := compileTest(t, map[string]string{
		"shared/enums.proto": `syntax = "proto3"; package shared; enum State { OFF = 0; ON = 1; }`,
		"api.proto": `
			syntax = "proto3";
			import "shared/enums.proto";
			package sample;
			message Query {
				int32 signed = 1;
				fixed64 counter = 2;
				repeated sint32 deltas = 3;
				oneof choice { bytes blob = 4; string text = 5; }
				map<string, shared.State> states = 6;
			}
			message Reply {}
			service Search { rpc Run(Query) returns (Reply); }
		`,
	})
	method, ok := s.Method("sample.Search.Run")
	if !ok || method.Input.Name != "sample.Query" || method.Output.Name != "sample.Reply" {
		t.Fatalf("method = %+v", method)
	}
	fields := Values{
		"signed": -2, "counter": uint64(0x0102030405060708),
		"deltas": []any{-1, 0, 150}, "blob": []byte{0, 0xff},
		"states": map[any]any{"z": "ON", "a": "OFF"},
	}
	wire, err := method.Input.Encode(fields)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("08feffffffffffffffff011108070605040302011a040100ac02220200ff32050a0161100032050a017a1001")
	if !bytes.Equal(wire, want) {
		t.Fatalf("wire = %x, want %x", wire, want)
	}
	// An unpacked repeated integer appends to the packed values. A later oneof
	// field replaces the earlier field. Unknown groups are skipped.
	wire = append(wire, 0x18, 8, 0x2a, 1, 'x', 0x3b, 8, 2, 0x3c)
	values, err := method.Input.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	expected := Values{
		"signed": int32(-2), "counter": uint64(0x0102030405060708),
		"deltas": []any{int32(-1), int32(0), int32(150), int32(4)}, "text": "x",
		"states": map[any]any{"z": int32(1), "a": int32(0)},
	}
	if !reflect.DeepEqual(values, expected) {
		t.Fatalf("values = %#v, want %#v", values, expected)
	}
	fields["text"] = "collision"
	if _, err := method.Input.Encode(fields); err == nil {
		t.Fatal("accepted two alternatives in oneof")
	}
}

func TestProto2GroupsExtensionsAndMerge(t *testing.T) {
	s := compileTest(t, map[string]string{
		"base.proto": `package example; message Base {
			extensions 10 to max;
			optional group Child = 1 { required string a = 2; required int32 b = 3; }
		}`,
		"extension.proto": `package example.add; import public "base.proto";
			extend .example.Base { optional uint32 sequence = 19; }`,
		"rpc.proto": `package example; import "extension.proto";
			service Inspect { rpc Get(Base) returns (stream Base); }`,
	})
	method, ok := s.Method("example.Inspect.Get")
	if !ok || !method.ServerStreaming || method.ClientStreaming {
		t.Fatalf("method = %+v", method)
	}
	// Two instances of a singular group merge before required fields are checked.
	wire := []byte{0x0b, 0x12, 1, 'v', 0x0c, 0x0b, 0x18, 7, 0x0c, 0x98, 1, 9}
	fields, err := method.Input.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	want := Values{"child": Values{"a": "v", "b": int32(7)}, "[example.add.sequence]": uint32(9)}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("fields = %#v, want %#v", fields, want)
	}
	merged, err := method.Input.Encode(fields)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(merged, []byte{0x0b, 0x12, 1, 'v', 0x18, 7, 0x0c, 0x98, 1, 9}) {
		t.Fatalf("merged wire = %x", merged)
	}
	for _, invalid := range [][]byte{
		{0x0b, 0x12, 1, 'v', 0x0c},           // Missing required group field.
		{0x0b, 0x3c},                         // Wrong end-group number.
		{0},                                  // Invalid field number.
		{0x98, 1, 0x80},                      // Truncated varint.
		{0x42, 0xff, 0xff, 0xff, 0xff, 0x0f}, // Truncated length-delimited value.
	} {
		if _, err := method.Input.Decode(invalid); err == nil {
			t.Errorf("accepted malformed wire %x", invalid)
		}
	}
}

func TestRejectMissingAndPrivateImports(t *testing.T) {
	for _, spec := range []string{
		`syntax = "proto3"; import "missing.proto";`,
		`syntax = "proto3"; import "bridge.proto"; message M{ Foreign member = 1; }`,
		`syntax = "proto3"; message M { reserved 4 to 6; string member = 4; }`,
		`syntax = "proto3"; message M { repeated string member = 1 [packed = true]; }`,
	} {
		_, err := Compile(map[string]storage.Reader{
			"input.proto":   strings.NewReader(spec),
			"bridge.proto":  strings.NewReader(`import "foreign.proto";`),
			"foreign.proto": strings.NewReader(`message Foreign {}`),
		})
		if err == nil {
			t.Errorf("compiled invalid input %s", spec)
		}
	}
}
