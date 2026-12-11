package pdp11

import (
	"encoding/binary"
	"testing"

	"go.starlark.net/starlark"
)

func TestConsoleThroughBootstrap(t *testing.T) {
	// MOVB @#177562,@#177566 copies the console receiver to the transmitter.
	// The zero-filled word following the instruction is HALT.
	disk := make([]byte, 512)
	for i, word := range []uint16{0o113737, 0o177562, 0o177566} {
		binary.LittleEndian.PutUint16(disk[2*i:], word)
	}
	env := starlark.StringDict{
		"pdp11": starlark.NewBuiltin("pdp11", Builtin),
		"disk":  starlark.Bytes(disk),
	}
	thread := &starlark.Thread{Name: t.Name()}
	globals, err := starlark.ExecFile(thread, "console.star", `
machine = pdp11([disk])
sent = machine.console.write_available(b"z")
stop = machine.run(4)
output = machine.console.read_available(maximum = 10)
`, env)
	if err != nil {
		t.Fatal(err)
	}
	if globals["output"] != starlark.Bytes("z") {
		t.Fatalf("console output = %v", globals["output"])
	}
	reason, err := globals["stop"].(starlark.HasAttrs).Attr("reason")
	if err != nil || reason != starlark.String("halt") {
		t.Fatalf("stop reason = %v, %v", reason, err)
	}
	for _, expr := range []string{"pdp11([])", "pdp11([b'x'])", "pdp11([disk]).run(0)"} {
		if _, err := starlark.Eval(thread, "invalid.star", expr, env); err == nil {
			t.Errorf("accepted %s", expr)
		}
	}
}
