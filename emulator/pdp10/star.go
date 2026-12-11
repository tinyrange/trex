package pdp10

import (
	"errors"
	"fmt"

	blockstar "github.com/tinyrange/trex/block/star"
	"github.com/tinyrange/trex/channel"
	channelstar "github.com/tinyrange/trex/channel/star"
	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// Builtin attaches a KS10 RP06 system pack and loads its original bootstrap.
func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	secondary := starlark.Value(starlark.None)
	if err := starlark.UnpackArgs("pdp10", args, kwargs, "pack", &value, "secondary?", &secondary); err != nil {
		return nil, err
	}
	primary, err := diskForValue(value)
	if err != nil {
		return nil, err
	}
	m, err := newMachine(primary.pack)
	if err != nil {
		return nil, err
	}
	primary.volumeValid = true
	m.disk.units[0] = primary
	if secondary != starlark.None {
		m.disk.units[1], err = diskForValue(secondary)
		if err != nil {
			return nil, err
		}
	}
	console, device, err := channel.NewMemoryPair(65536)
	if err != nil {
		return nil, err
	}
	run := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var instructions, historySize int
		if err := starlark.UnpackArgs("pdp10.run", args, kwargs, "instructions", &instructions, "history?", &historySize); err != nil {
			return nil, err
		}
		if instructions < 1 || instructions > 1000000 {
			return nil, fmt.Errorf("pdp10.run: expected 1 to 1000000 instructions")
		}
		if historySize < 0 || historySize > 128 {
			return nil, fmt.Errorf("pdp10.run: history must be between 0 and 128 instructions")
		}
		type instructionState struct{ pc, instruction, stack uint64 }
		history := make([]instructionState, historySize)
		traced := 0
		reason := "budget"
		var input [1]byte
		executed := 0
		for {
			if len(m.console) != 0 {
				written, err := device.WriteAvailable(m.console)
				m.console = m.console[written:]
				if errors.Is(err, channel.ErrWouldBlock) {
					reason = "output"
					break
				}
				if err != nil {
					return nil, err
				}
				m.console = m.console[:0]
			}
			if reason != "budget" || executed == instructions {
				break
			}
			if device.HasInput() && m.inputPollDue() {
				if _, err := device.ReadAvailable(input[:]); err != nil {
					return nil, err
				}
				m.receiveConsole(input[0])
			}
			pc, stack := m.pc, m.ac[1]
			err := m.step()
			if historySize != 0 {
				history[traced%historySize] = instructionState{pc, m.lastInstruction, stack}
				traced++
			}
			if err != nil {
				reason = err.Error()
				continue
			}
			executed++
		}
		acs := make(starlark.Tuple, len(m.ac))
		for i, word := range m.ac {
			acs[i] = starlark.MakeUint64(word)
		}
		trace := make(starlark.Tuple, min(traced, historySize))
		for i := range trace {
			entry := history[(traced-len(trace)+i)%historySize]
			trace[i] = starlark.Tuple{starlark.MakeUint64(entry.pc), starlark.MakeUint64(entry.instruction), starlark.MakeUint64(entry.stack)}
		}
		return star.NewRecord(starlark.StringDict{
			"history":      trace,
			"pc":           starlark.MakeUint64(m.pc),
			"steps":        starlark.MakeInt(executed),
			"reason":       starlark.String(reason),
			"accumulators": acs,
			"ubr":          starlark.MakeUint64(m.ubr),
			"ebr":          starlark.MakeUint64(m.ebr),
			"last_fault":   m.faultRecord(),
			"flags":        starlark.MakeUint64(m.flags),
			"apr":          starlark.MakeUint64(m.interrupts.aprEnable<<18 | m.interrupts.readAPR()),
			"pi":           starlark.MakeUint64(m.interrupts.requests<<18 | m.interrupts.readPI()),
			"interval":     starlark.MakeUint64(m.clock.interval),
			"time_base":    starlark.Tuple{starlark.MakeUint64(m.clock.base[0]), starlark.MakeUint64(m.clock.base[1])},
		}), nil
	}
	read := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var address, count int
		if err := starlark.UnpackArgs("pdp10.read_words", args, kwargs, "address", &address, "count", &count); err != nil {
			return nil, err
		}
		if address < 0 || address > len(m.memory) || count < 0 || count > 512 || count > len(m.memory)-address {
			return nil, fmt.Errorf("pdp10.read_words: expected a physical range of up to 512 words")
		}
		words := make(starlark.Tuple, count)
		for i, word := range m.memory[address : address+count] {
			words[i] = starlark.MakeUint64(word)
		}
		return words, nil
	}
	return star.NewRecord(starlark.StringDict{
		"read_words": starlark.NewBuiltin("read_words", read),
		"console":    channelstar.New("KS10 console", console),
		"run":        starlark.NewBuiltin("run", run),
	}), nil
}

func (m *machine) faultRecord() starlark.Value {
	if m.lastFault == nil {
		return starlark.None
	}
	fault := m.lastFault
	return star.NewRecord(starlark.StringDict{
		"pc":          starlark.MakeUint64(fault.pc),
		"instruction": starlark.MakeUint64(fault.instruction),
		"address":     starlark.MakeUint64(fault.address),
		"pointer":     starlark.MakeUint64(fault.pte),
		"write":       starlark.Bool(fault.write),
	})
}

func diskForValue(value starlark.Value) (rpUnit, error) {
	if device, err := blockstar.AsDevice(value); err == nil {
		unit := rpUnit{pack: blockstar.View(device)}
		if device.Capabilities().Writable {
			unit.writer, _ = device.(blockstar.BlockDeviceWriter)
		}
		return unit, nil
	}
	if pack, ok := value.(storage.Reader); ok {
		return rpUnit{pack: pack}, nil
	}
	return rpUnit{}, fmt.Errorf("pdp10: expected an RP06 disk pack")
}
