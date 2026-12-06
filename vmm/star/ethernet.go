package star

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/vmm/ethernet"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

type switchValue struct{ switcher *ethernet.Switch }

// NewSwitchValue wraps an explicitly supplied private Ethernet domain for an
// embedding application's machine recipe. It does not attach a host network.
func NewSwitchValue(s *ethernet.Switch) starlark.Value { return &switchValue{switcher: s} }

func (v *switchValue) ConnectEthernet() ethernet.Endpoint { return v.switcher.Connect() }
func (*switchValue) String() string                       { return "<vmm.switch>" }
func (*switchValue) Type() string                         { return "vmm_switch" }
func (*switchValue) Freeze()                              {}
func (*switchValue) Truth() starlark.Bool                 { return true }
func (*switchValue) Hash() (uint32, error)                { return 0, fmt.Errorf("unhashable vmm switch") }
func (*switchValue) AttrNames() []string                  { return []string{"connect", "https_client"} }

func (v *switchValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "connect":
		return starlark.NewBuiltin(name, v.connect), nil
	case "https_client":
		return starlark.NewBuiltin(name, v.httpsClient), nil
	default:
		return nil, nil
	}
}

func (v *switchValue) connect(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
		return nil, err
	}
	port := v.switcher.Connect()
	return starlarkstruct.FromStringDict(starlark.String("ethernet_port"), starlark.StringDict{
		"send": starlark.NewBuiltin("send", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var frame starlark.Bytes
			if err := starlark.UnpackArgs("send", args, kwargs, "frame", &frame); err != nil {
				return nil, err
			}
			return starlark.None, port.Send([]byte(frame))
		}),
		"receive": starlark.NewBuiltin("receive", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs("receive", args, kwargs); err != nil {
				return nil, err
			}
			return starlark.Bytes(port.Receive()), nil
		}),
		"close": starlark.NewBuiltin("close", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs("close", args, kwargs); err != nil {
				return nil, err
			}
			return starlark.None, port.Close()
		}),
	}), nil
}

func switchBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var internet bool
	mac := "02:54:52:00:00:01"
	if err := starlark.UnpackArgs("switch", args, kwargs, "internet?", &internet, "mac?", &mac); err != nil {
		return nil, err
	}
	if internet {
		factory, ok := thread.Local(internetFactoryKey).(InternetFactory)
		if !ok {
			return nil, fmt.Errorf("internet requires trex -allow-internet")
		}
		guest, err := parseMAC(mac)
		if err != nil {
			return nil, err
		}
		lan, err := factory(guest)
		if err != nil {
			return nil, err
		}
		return NewSwitchValue(lan), nil
	}
	return &switchValue{ethernet.NewSwitch()}, nil
}
func parseMAC(value string) ([6]byte, error) {
	var mac [6]byte
	parts := strings.Split(value, ":")
	if len(parts) != 6 {
		return mac, fmt.Errorf("mac requires six colon-separated hexadecimal bytes")
	}
	for i, p := range parts {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != 1 {
			return mac, fmt.Errorf("invalid mac")
		}
		mac[i] = b[0]
	}
	if mac[0]&1 != 0 || mac == [6]byte{} {
		return mac, fmt.Errorf("mac must be nonzero unicast")
	}
	return mac, nil
}
