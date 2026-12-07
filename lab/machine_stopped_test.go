package lab

import (
	"strings"
	"testing"

	starvalue "github.com/tinyrange/trex/script/value"
	"go.starlark.net/starlark"
)

type stoppedMachine struct{ result starlark.Value }

func (*stoppedMachine) String() string        { return "machine" }
func (*stoppedMachine) Type() string          { return "machine" }
func (*stoppedMachine) Freeze()               {}
func (*stoppedMachine) Truth() starlark.Bool  { return true }
func (*stoppedMachine) Hash() (uint32, error) { return 0, nil }
func (*stoppedMachine) AttrNames() []string   { return []string{"wait"} }
func (m *stoppedMachine) Attr(name string) (starlark.Value, error) {
	if name != "wait" {
		return nil, nil
	}
	return starlark.NewBuiltin("wait", func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		return m.result, nil
	}), nil
}

func TestMachineStoppedReportsReason(t *testing.T) {
	result := func(reason, detail string, clean bool) starlark.Value {
		return starvalue.NewRecord(starlark.StringDict{"reason": starlark.String(reason), "detail": starlark.String(detail), "clean": starlark.Bool(clean)})
	}
	thread := &starlark.Thread{}
	var logged []string
	log := func(line string) { logged = append(logged, line) }

	if err := machineStopped(thread, &stoppedMachine{result("shutdown", "ACPI S5", true)}, log); err != nil {
		t.Fatalf("power-off failed the node: %v", err)
	}
	if len(logged) != 1 || logged[0] != "machine stopped: shutdown: ACPI S5" {
		t.Fatalf("logged %q", logged)
	}
	err := machineStopped(thread, &stoppedMachine{result("guest_failure", "x86 triple fault", false)}, log)
	if err == nil || !strings.Contains(err.Error(), "guest_failure: x86 triple fault") {
		t.Fatalf("unclean stop error = %v", err)
	}
}
