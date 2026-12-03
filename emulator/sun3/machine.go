// Package sun3 implements the Sun-3 workstation board and boot monitor.
package sun3

import (
	"encoding/binary"
	"io"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/intersil7170"
	"github.com/tinyrange/trex/emulator/sunprom"
	"github.com/tinyrange/trex/emulator/sunsc"
	"github.com/tinyrange/trex/emulator/z8530"
)

const rom = 0x0fef0000

type Bus struct {
	cpu.Memory
	clock     intersil7170.Clock
	serial    [2]z8530.Port
	adapter   *sunsc.Controller
	mmu       mmu
	user      bool
	led       byte
	interrupt byte
	parity    byte
	eeprom    [2048]byte
	disk      block.Device
	console   io.Writer
}

func NewBus(memory cpu.Memory, disk block.Device, console io.Writer) (*Bus, error) {
	b := &Bus{Memory: memory, disk: disk, console: console}
	if b.console == nil {
		b.console = io.Discard
	}
	b.serial[1].InitializeConsole()
	b.clock = intersil7170.New()
	var err error
	b.adapter, err = sunsc.New(disk, b.dmaCycle)
	if err != nil {
		return nil, err
	}
	b.mmu.initialize()
	return b, nil
}

func (b *Bus) long(addr uint32) (uint32, error) {
	var p [4]byte
	err := b.ReadMemory(uint64(addr), p[:], cpu.Read)
	return binary.BigEndian.Uint32(p[:]), err
}

// FirmwareService handles private line-A words in the replacement ROM. A
// boot table implements the release's open/close/strategy ABI on the supplied
// disk. Its strategy accepts sector requests and has no filesystem knowledge.
func (b *Bus) FirmwareService(pc uint32, op uint16, sp uint32) (uint32, bool, error) {
	if op < 0xa000 || op > 0xa005 || pc != rom+0x800+uint32(op-0xa000)*4 {
		return 0, false, nil
	}
	physical, _, err := b.translate(pc, cpu.Execute, false)
	if err != nil || physical != 8<<20+uint64(pc-rom) {
		return 0, false, nil
	}
	if op <= 0xa001 {
		return 0, true, sunprom.WriteConsole(b, b.console, sp, op == 0xa001)
	}
	req, err := b.long(sp + 4)
	if err != nil {
		return 0, true, err
	}
	if op == 0xa005 {
		context := req
		va, err := b.long(sp + 8)
		if err != nil {
			return 0, true, err
		}
		group, err := b.long(sp + 12)
		if err != nil {
			return 0, true, err
		}
		b.mmu.segment[context&7][va>>17&2047] = byte(group)
		return 0, true, nil
	}
	if op == 0xa003 {
		return 0, true, nil
	} // close
	var rw uint32
	if op == 0xa004 {
		rw, err = b.long(sp + 8)
		if err != nil {
			return 0, true, err
		}
	}
	value, err := sunprom.DiskRequest(b, b.disk, req, rw, op == 0xa002, false)
	return value, true, err
}
