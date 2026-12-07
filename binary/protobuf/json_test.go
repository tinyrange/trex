package protobuf

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/storage"
)

func TestJSONWithSchemaTypes(t *testing.T) {
	schema, err := Compile(map[string]storage.Reader{"demo.proto": bytes.NewReader([]byte(`
		syntax = "proto3";
		enum Mode { OFF = 0; ON = 1; }
		message Sample {
			uint64 identifier = 1;
			bytes blob = 2;
			map<bool, Mode> modes = 3;
			double value = 4;
		}
	`))})
	if err != nil {
		t.Fatal(err)
	}
	message, _ := schema.Message("Sample")
	values, err := message.ParseJSON([]byte(`{"identifier":"18446744073709551615","blob":"AAE=","modes":{"false":"ON"},"value":1}`))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := message.Encode(values)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := message.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	data, err := MarshalJSON(decoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`18446744073709551615`, `"AAE="`, `"false": 1`, `"value": 1`} {
		if !bytes.Contains(data, []byte(expected)) {
			t.Fatalf("missing %q in %s", expected, data)
		}
	}
	if _, err := message.ParseJSON([]byte(`{} {}`)); err == nil {
		t.Fatal("accepted a second JSON object")
	}
}
