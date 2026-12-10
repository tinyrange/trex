// Package armgoldfish implements the ARM926 Goldfish machine used by early
// Android SDK images.
package armgoldfish

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strings"
	"time"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/emulator/arm"
	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/vmm/goldfish"
)

const (
	kernelAddress = 0x10000
	initrdAddress = 0x800000
	atagAddress   = 0x100
	boardID       = 1441

	picBase   = 0xff000000
	busBase   = 0xff001000
	ttyBase   = 0xff002000
	timerBase = 0xff003000
	rtcBase   = 0xff010000
	fbBase    = 0xff011000
	nandBase  = 0xff012000
	inputBase = 0xff013000
	inputIRQ  = 12
)

type Options struct {
	Kernel, Initrd storage.Reader
	Banks          []goldfish.NANDBank
	Memory         int
	CommandLine    string
	// Epoch is the RTC time at reset. Emulated elapsed time is derived
	// from CPU work and scheduled device deadlines.
	Epoch time.Time
}

type platformDevice struct {
	name                       string
	id, base, size, irq, lines uint32
}

type Machine struct {
	CPU                                *arm.CPU
	ram                                []byte
	nand                               *goldfish.NAND
	fb                                 goldfish.Framebuffer
	keyboard                           *goldfish.Keyboard
	serial, tty                        *channel.Memory
	devices                            []platformDevice
	device                             int
	enabled, level                     uint32
	ttyEnabled                         bool
	ttyPointer, ttyLength              uint32
	ttyInput                           []byte
	clock, alarm, timerLatch, rtcLatch uint64
	epoch                              time.Time
	alarmArmed                         bool
}

func New(o Options) (*Machine, error) {
	if o.Memory < 16<<20 || o.Memory > 512<<20 || o.Memory%4096 != 0 {
		return nil, fmt.Errorf("ARM Goldfish: memory must be page-aligned and 16–512 MiB")
	}
	if o.Kernel == nil || o.Kernel.Size() < 48 || o.Kernel.Size() > initrdAddress-kernelAddress ||
		o.Initrd == nil || o.Initrd.Size() <= 0 || o.Initrd.Size() > int64(o.Memory-initrdAddress) {
		return nil, fmt.Errorf("ARM Goldfish: kernel and initrd must fit their boot regions")
	}
	if len(o.CommandLine) > 1023 || strings.IndexByte(o.CommandLine, 0) >= 0 {
		return nil, fmt.Errorf("ARM Goldfish: invalid Linux command line")
	}
	var header [48]byte
	if _, err := block.ReadFullAt(o.Kernel, header[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(header[0x24:]) != 0x016f2818 {
		return nil, fmt.Errorf("ARM Goldfish: invalid ARM Linux zImage magic")
	}
	serial, tty, err := channel.NewMemoryPair(4 << 20)
	if err != nil {
		return nil, err
	}
	m := &Machine{
		ram: make([]byte, o.Memory), serial: serial, tty: tty,
		epoch: o.Epoch, device: -1,
		devices: []platformDevice{
			{"goldfish_interrupt_controller", ^uint32(0), picBase, 0x1000, 0, 0},
			{"goldfish_device_bus", ^uint32(0), busBase, 0x1000, 1, 1},
			{"goldfish_timer", ^uint32(0), timerBase, 0x1000, 3, 1},
			{"goldfish_rtc", ^uint32(0), rtcBase, 0x1000, 10, 1},
			{"goldfish_tty", 0, ttyBase, 0x1000, 4, 1},
			{"goldfish_fb", 0, fbBase, 0x1000, 11, 1},
			{"goldfish_nand", 0, nandBase, 0x1000, 0, 0},
			{"goldfish_events", ^uint32(0), inputBase, 0x1000, inputIRQ, 1},
		},
	}
	if o.Epoch.IsZero() {
		m.epoch = time.Unix(0, 0)
	}
	if _, err := block.ReadFullAt(o.Kernel, m.ram[kernelAddress:kernelAddress+int(o.Kernel.Size())], 0); err != nil {
		return nil, err
	}
	if _, err := block.ReadFullAt(o.Initrd, m.ram[initrdAddress:initrdAddress+int(o.Initrd.Size())], 0); err != nil {
		return nil, err
	}
	copy(m.ram[atagAddress:], atags(uint32(o.Memory), uint32(o.Initrd.Size()), o.CommandLine))
	m.CPU = arm.New(m, kernelAddress)
	m.CPU.R[1], m.CPU.R[2] = boardID, atagAddress
	m.keyboard = goldfish.NewKeyboard(func(level bool) { m.irq(inputIRQ, level) })
	m.nand, err = goldfish.NewNAND(o.Banks, m.CPU.DMA)
	if err != nil {
		return nil, err
	}
	m.fb = goldfish.Framebuffer{
		Width: 320, Height: 480,
		IRQ: func(level bool) error { m.irq(11, level); return nil },
		Pixels: func(address, size uint64) ([]byte, error) {
			if address > uint64(len(m.ram)) || size > uint64(len(m.ram))-address {
				return nil, fmt.Errorf("ARM Goldfish: framebuffer outside RAM")
			}
			return m.ram[address : address+size], nil
		},
	}
	return m, nil
}

func atags(memory, initrdSize uint32, cmdline string) []byte {
	words := []uint32{
		5, 0x54410001, 1, 4096, 0, // ATAG_CORE
		4, 0x54410002, memory, 0, // ATAG_MEM
		4, 0x54420005, initrdAddress, initrdSize, // ATAG_INITRD2
	}
	n := (len(cmdline) + 4) / 4
	words = append(words, uint32(n+2), 0x54410009)
	out := make([]byte, (len(words)+n+2)*4)
	for i, word := range words {
		binary.LittleEndian.PutUint32(out[i*4:], word)
	}
	copy(out[len(words)*4:], cmdline)
	return out
}

func (m *Machine) Close() error {
	m.ram = nil
	m.nand = nil
	return errors.Join(m.serial.Close(), m.tty.Close())
}

func (m *Machine) Serial() *channel.Memory { return m.serial }

func (m *Machine) Key(code uint32, down bool) error { return m.keyboard.Key(code, down) }

func (m *Machine) Scanout(p []byte) bool { return m.fb.Scanout(p) }

type Stop struct {
	Reason   string
	Steps    uint64
	PC, CPSR uint32
	Detail   string
}

func (m *Machine) Run(ctx context.Context, budget uint64) Stop {
	result := Stop{Reason: "budget"}
	if m.ram == nil {
		return Stop{Reason: "closed"}
	}
	for result.Steps < budget {
		if result.Steps&4095 == 0 {
			if err := ctx.Err(); err != nil {
				result.Reason, result.Detail = "interrupted", err.Error()
				break
			}
		}
		if m.ttyEnabled && m.tty.HasInput() {
			m.irq(4, true)
		}
		if m.CPU.Waiting && !m.CPU.IRQ {
			deadline := m.fb.Deadline()
			next := uint64(0)
			if !deadline.IsZero() {
				next = uint64(deadline.Sub(m.epoch))
			}
			if m.alarmArmed && (next == 0 || m.alarm < next) {
				next = m.alarm
			}
			if next == 0 {
				result.Reason = "waiting"
				break
			}
			m.clock = max(next, m.clock)
		}
		m.clock += 10 // 100 MHz virtual instruction clock.
		if m.alarmArmed && m.clock >= m.alarm {
			m.alarmArmed = false
			m.irq(3, true)
		}
		if deadline := m.fb.Deadline(); !deadline.IsZero() && (result.Steps&1023 == 0 || m.CPU.Waiting) {
			if err := m.fb.Poll(m.now()); err != nil {
				result.Reason, result.Detail = "device", err.Error()
				break
			}
		}
		pc := m.CPU.R[15]
		if err := m.CPU.Step(); err != nil {
			result.Reason, result.Detail = "instruction", err.Error()
			result.PC, result.CPSR = pc, m.CPU.CPSR
			return result
		}
		result.Steps++
	}
	result.PC, result.CPSR = m.CPU.R[15], m.CPU.CPSR
	return result
}

func (m *Machine) now() time.Time { return m.epoch.Add(time.Duration(m.clock)) }

func (m *Machine) irq(line uint32, level bool) {
	mask := uint32(1) << line
	m.level &^= mask
	if level {
		m.level |= mask
	}
	m.CPU.IRQ = m.level&m.enabled != 0
}

func (m *Machine) Read(address uint32, width int) (uint32, error) {
	if uint64(address)+uint64(width) <= uint64(len(m.ram)) {
		switch width {
		case 1:
			return uint32(m.ram[address]), nil
		case 2:
			return uint32(binary.LittleEndian.Uint16(m.ram[address:])), nil
		case 4:
			return binary.LittleEndian.Uint32(m.ram[address:]), nil
		}
	}
	base, offset := address&^0xfff, address&0xfff
	if base == inputBase {
		return m.keyboard.Read(offset, width)
	}
	if width == 4 && offset&3 == 0 {
		switch base {
		case picBase:
			pending := m.level & m.enabled
			if offset == 0 {
				return uint32(bits.OnesCount32(pending)), nil
			}
			if offset == 4 && pending != 0 {
				return uint32(bits.TrailingZeros32(pending)), nil
			}
			return 0, nil
		case busBase:
			return m.busRead(offset), nil
		case ttyBase:
			if offset == 4 {
				m.fillTTY()
				return uint32(len(m.ttyInput)), nil
			}
			return 0, nil
		case timerBase, rtcBase:
			return m.timerRead(base, offset), nil
		case fbBase:
			x, err := m.fb.Read(uint64(offset), width)
			return uint32(x), err
		case nandBase:
			x, err := m.nand.Read(uint64(offset), width)
			return uint32(x), err
		}
	}
	return 0, fmt.Errorf("ARM Goldfish: unmapped read %#x/%d", address, width)
}

func (m *Machine) Write(address uint32, width int, value uint32) error {
	if uint64(address)+uint64(width) <= uint64(len(m.ram)) {
		switch width {
		case 1:
			m.ram[address] = byte(value)
			return nil
		case 2:
			binary.LittleEndian.PutUint16(m.ram[address:], uint16(value))
			return nil
		case 4:
			binary.LittleEndian.PutUint32(m.ram[address:], value)
			return nil
		}
	}
	base, offset := address&^0xfff, address&0xfff
	if base == inputBase {
		return m.keyboard.Write(offset, width, value)
	}
	if offset&3 == 0 && (width == 4 || address == ttyBase && width == 1) {
		switch base {
		case picBase:
			switch offset {
			case 8:
				m.enabled = 0
			case 12:
				m.enabled &^= 1 << (value & 31)
			case 16:
				m.enabled |= 1 << (value & 31)
			}
			m.CPU.IRQ = m.level&m.enabled != 0
			return nil
		case busBase:
			if offset == 0 && value == 0 {
				m.device = -1
				m.irq(1, true)
			}
			if offset == 4 && m.device >= 0 && m.device < len(m.devices) {
				return m.CPU.DMA(value, []byte(m.devices[m.device].name), true)
			}
			return nil
		case ttyBase:
			return m.ttyWrite(offset, value)
		case timerBase, rtcBase:
			m.timerWrite(base, offset, value)
			return nil
		case fbBase:
			return m.fb.Write(uint64(offset), width, uint64(value), m.now())
		case nandBase:
			return m.nand.Write(uint64(offset), width, uint64(value))
		}
	}
	return fmt.Errorf("ARM Goldfish: unmapped write %#x/%d = %#x", address, width, value)
}
