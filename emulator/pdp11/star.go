// Package pdp11 connects Renvo's PDP-11/45 board to portable media and console channels.
package pdp11

import (
	"errors"
	"fmt"

	"github.com/tinyrange/trex/channel"
	channelstar "github.com/tinyrange/trex/channel/star"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
	board "renvo.dev/emulators/pdp11machine"
)

// Builtin attaches ordered RK05 packs (RK0 first) and executes the disk bootstrap.
func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var disks *starlark.List
	if err := starlark.UnpackArgs("pdp11", args, kwargs, "disks", &disks); err != nil {
		return nil, err
	}
	m := board.New()
	if disks.Len() < 1 || disks.Len() > len(m.Disks) {
		return nil, fmt.Errorf("pdp11: attach between one and eight RK05 disks")
	}
	for i := 0; i < disks.Len(); i++ {
		data, err := starfile.BytesForValue(disks.Index(i), board.DiskSize)
		if err != nil {
			return nil, err
		}
		if err := m.Mount(i, data); err != nil {
			return nil, fmt.Errorf("RK%d: %w", i, err)
		}
	}
	if err := m.Boot(); err != nil {
		return nil, err
	}
	console, device, err := channel.NewMemoryPair(65536)
	if err != nil {
		return nil, err
	}
	run := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var instructions int
		if err := starlark.UnpackArgs("pdp11.run", args, kwargs, "instructions", &instructions); err != nil {
			return nil, err
		}
		if instructions < 1 {
			return nil, fmt.Errorf("pdp11.run: positive instruction budget required")
		}
		var rx [1]byte
		reason := "budget"
		for i := 0; i < instructions; i++ {
			if len(m.Output) > 0 {
				_, err := device.WriteAvailable(m.Output)
				if errors.Is(err, channel.ErrWouldBlock) {
					reason = "output"
					break
				}
				if err != nil {
					return nil, err
				}
				m.Output = m.Output[:0]
			}
			if m.CPU.Halted {
				reason = "halt"
				break
			}
			if m.RXCS&0o200 == 0 && device.HasInput() {
				if _, err := device.ReadAvailable(rx[:]); err != nil {
					return nil, err
				}
				m.Receive(rx[0])
			}
			m.Step()
		}
		return starfile.NewRecord(starlark.StringDict{"reason": starlark.String(reason), "pc": starlark.MakeUint(uint(m.CPU.R[7]))}), nil
	}
	return starfile.NewRecord(starlark.StringDict{"console": channelstar.New("PDP-11 console", console), "run": starlark.NewBuiltin("run", run)}), nil
}
