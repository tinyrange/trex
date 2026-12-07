package star

import (
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func TestFileAndStarlarkRoundTrip(t *testing.T) {
	source := `syntax = "proto3";
		package test;
		message Child { bytes payload = 1; }
		message Input { map<int32, Child> nested = 1; }
		service Query { rpc Get(Input) returns (Child); }`
	globals, err := starlark.ExecFile(&starlark.Thread{}, "probe.star", `
schema = compile({"test.proto": real_file})
method = schema.method("test.Query.Get")
request = {"nested": {-7: {"payload": b"\x00\xff"}}}
same = request == method.input.decode(method.input.encode(request))
`, starlark.StringDict{"compile": Builtins()["compile"], "real_file": &starfile.Bytes{Name: "test.proto", Data: []byte(source)}})
	if err != nil {
		t.Fatal(err)
	}
	if globals["same"] != starlark.True {
		t.Fatal("Starlark file round trip changed the values")
	}
}
