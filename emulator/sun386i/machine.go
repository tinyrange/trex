// Package sun386i implements the Sun386i workstation using the native RFE x86
// processor. The monitor enters the SCSI primary in 32-bit protected mode.
package sun386i

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/i82077"
	"github.com/tinyrange/trex/emulator/wd33c93"
	"github.com/tinyrange/trex/emulator/z8530"
	"github.com/tinyrange/trex/scsi"
	"renvo.dev/rfe/x86"
)

const (
	monitorBase = 0xfffe0000
	primaryBase = 0x57000
)

type Machine struct {
	diagnosticLEDs              byte
	tod                         timekeeper
	dmaBase                     [8]channelDMA
	cycles                      uint64
	timers                      [4]intervalTimer
	timerGate                   byte
	printerData, printerControl byte
	serial                      z8530.Port
	floppy                      i82077.Controller
	console                     bytes.Buffer
	nvram                       [2048]byte
	idprom                      [32]byte
	ethernetControl             [4]byte
	diagB                       uint16
	systemControl               uint16
	busNMI                      bool
	memoryBoards                [4][2]byte
	interrupts                  [3]interruptBank
	scsi                        wd33c93.Controller
	target                      scsi.Disk
	dma                         [2]dmaBank
	dmaChannels                 [8]channelDMA
	dmaByte                     uint
	CPU                         *x86.CPU
	System                      *x86.System
	Disk                        block.Device
	ram, monitor                []byte
	ioError                     error
}

func New(disk block.Device) (*Machine, error) {
	m := &Machine{Disk: disk, systemControl: 0xc0, ram: make([]byte, 16<<20), monitor: make([]byte, 128<<10)}
	if _, err := disk.ReadAt(m.ram[primaryBase:primaryBase+15*512], 512); err != nil {
		return nil, err
	}
	target, err := scsi.NewDisk(disk, scsi.DiskIdentity{Vendor: "TinyRang", Product: "SCSI Disk", Revision: "0001"})
	if err != nil {
		return nil, err
	}
	m.tod.epoch = time.Unix(662688000, 0).UTC()
	m.target = target
	for i := range m.interrupts {
		m.interrupts[i].mask = 0xff
	}
	m.CPU = &x86.CPU{PC: primaryBase, Flags: 2}
	m.System = x86.NewPCSystem(m.CPU, m, m)
	m.System.Enable386TLB()
	m.installMonitorPaging()
	// Flat code and data descriptors visible at the monitor handoff.
	m.System.GDTR = x86.Table{Base: 0x1000, Limit: 23}
	// The standalone loader copies the monitor IDT, then replaces just
	// the offset of vector 255 with its own system-call dispatcher.
	const idt = 0x8000
	m.System.IDTR = x86.Table{Base: idt, Limit: 256*8 - 1}
	for vector := 0; vector < 256; vector++ {
		addr := uint32(monitorBase + 0x1000 + 4*vector)
		gate := m.ram[idt+8*vector:]
		binary.LittleEndian.PutUint16(gate, uint16(addr))
		binary.LittleEndian.PutUint16(gate[2:], 8)
		gate[5] = 0x8e
		binary.LittleEndian.PutUint16(gate[6:], uint16(addr>>16))
	}
	for i := range m.System.Segments {
		m.System.Segments[i] = x86.Segment{Selector: 16, Limit: 0xffffffff, Flags: 0xc093}
	}
	m.System.Segments[1] = x86.Segment{Selector: 8, Limit: 0xffffffff, Flags: 0xc09b}
	binary.LittleEndian.PutUint64(m.ram[0x1008:], 0x00cf9b000000ffff)
	binary.LittleEndian.PutUint64(m.ram[0x1010:], 0x00cf93000000ffff)
	// The loader installs the kernel over low application RAM. Its live
	// stack and firmware arguments belong in the monitor global-data alias.
	const globram = 0xfffd0000
	m.CPU.R[x86.RSP] = globram + 0x5000 - 16
	binary.LittleEndian.PutUint32(m.monitor, globram+0x5000)
	// The ROM vector holds a pointer to the current boot parameter pointer.
	const pointer, param = 0x2000, 0x2100
	binary.LittleEndian.PutUint32(m.monitor[12:], globram+pointer)
	binary.LittleEndian.PutUint32(m.ram[pointer:], globram+param)
	binary.LittleEndian.PutUint32(m.ram[param:], globram+param+0x20)
	copy(m.ram[param+0x20:], "sd(0,0,0)vmunix\x00")
	copy(m.ram[param+0x84:], "sd")
	binary.LittleEndian.PutUint32(m.ram[param+0x94:], globram+param+0x29)
	m.nvram[0x14] = byte(len(m.ram) >> 20)
	m.idprom[0], m.idprom[1] = 1, 0x31
	copy(m.idprom[2:8], []byte{8, 0, 0x20, 0, 0, 1})
	m.idprom[14] = 1
	for _, v := range m.idprom[:15] {
		m.idprom[15] ^= v
	}
	m.serial.InitializeConsole()
	m.installConsole()
	return m, nil
}

const monitorConsolePort = 0xf5
const monitorClockPort = 0xf6

func (m *Machine) installConsole() {
	// v_mayget returns -1 when input is empty. v_mayput returns zero
	// when it accepts a character. Both obey the monitor's i386 cdecl ABI.
	const input, output = 0x400, 0x410
	copy(m.monitor[input:], []byte{0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3})
	copy(m.monitor[output:], []byte{0x8a, 0x44, 0x24, 0x04, 0xe6, monitorConsolePort, 0x31, 0xc0, 0xc3})
	set := func(offset int, v uint32) { binary.LittleEndian.PutUint32(m.monitor[offset:], v) }
	set(0x18, monitorBase+output)
	set(0x1c, monitorBase+input)
	set(0x20, monitorBase+output)
	// The progress meter draws on the optional local monitor display.
	// A serial-console workstation has no pixels to update.
	m.monitor[0x420] = 0xc3
	set(0xec, monitorBase+0x420)
	set(0xf0, monitorBase+0x420)
	const globals = 0x2300
	// The system clock interrupt calls v_tickhand even after SunOS owns
	// the IDT. Publish the monitor millisecond count in its global RAM.
	const tick = 0x430
	const milliseconds = 0xfffd0000 + globals + 12
	copy(m.monitor[tick:], []byte{0xe5, monitorClockPort, 0xa3, 0, 0, 0, 0, 0xc3})
	binary.LittleEndian.PutUint32(m.monitor[tick+3:], milliseconds)
	// v_fbthere and v_fbtype point to words even on a serial-only system.
	set(0x7c, 0xfffd0000+globals+16)
	set(0xa0, 0xfffd0000+globals+20)
	binary.LittleEndian.PutUint32(m.ram[globals+20:], 0xffffffff)
	set(0x9c, milliseconds)
	set(0xe4, monitorBase+tick)
	set(0x10, 0xfffd0000+globals)
	set(0xb8, 0xfffd0000+globals+4)
	set(0x28, 0xfffd0000+globals+8)
	set(0x2c, 0xfffd0000+globals+9)
	m.ram[globals+8], m.ram[globals+9] = 1, 1
	binary.LittleEndian.PutUint32(m.ram[globals:], uint32(len(m.ram)))
	binary.LittleEndian.PutUint32(m.ram[globals+4:], uint32(len(m.ram)))

}

// The monitor hands off with RAM identity mapped. The SCSI primary edits
// PTEs through the page-directory alias, then reloads CR3 before using DMA.
func (m *Machine) installMonitorPaging() {
	const directory, lowTable, highTable = 0x14000, 0x15000, 0x16000
	entry := func(table int, index int, physical uint32) {
		binary.LittleEndian.PutUint32(m.ram[table+4*index:], physical|3)
	}
	entry(directory, 0, lowTable)
	entry(directory, 1023, highTable)
	for page := 0; page < 1024; page++ {
		entry(lowTable, page, uint32(page)<<12)
	}
	mapHigh := func(virtual, physical uint32) { entry(highTable, int(virtual>>12&1023), physical) }
	mapHigh(0xfff9f000, directory)
	mapHigh(0xfffa0000, lowTable)
	mapHigh(0xfffa1000, highTable)
	mapHigh(0xfff04000, 0xfa000000)
	mapHigh(0xfff05000, 0xf9000000)
	mapHigh(0xfff06000, 0xf8000000)
	for i := uint32(0); i < 4; i++ {
		mapHigh(0xfff9a000+i*4096, 0xf0000000+i*0x2000000)
	}
	mapHigh(0xfff07000, 0xd0000000)
	mapHigh(0xfff01000, 0xfd000000)
	mapHigh(0xfff00000, 0xfe000000)
	mapHigh(0xfff02000, 0xfc000000)
	mapHigh(0xfff03000, scsiBase)
	mapHigh(0xfff18000, 0xb0000000)
	for _, span := range [][3]uint32{{0xfffd0000, 0, 0x5000}, {0xffcc0000, 0x340000, 0x40000}, {0xfff1a000, 0x380000, 0x80000}} {
		for off := uint32(0); off < span[2]; off += 4096 {
			mapHigh(span[0]+off, span[1]+off)
		}
	}
	for a := uint64(monitorBase); a < 1<<32; a += 4096 {
		mapHigh(uint32(a), uint32(a))
	}
	m.System.CR[3] = directory
	m.System.CR[0] = 0x80000011
}

func (m *Machine) memory(a uint64, n int) ([]byte, error) {
	if n < 0 || uint64(n) > 1<<32 || a > 1<<32-uint64(n) {
		return nil, fmt.Errorf("sun386i: invalid memory range %#x+%d", a, n)
	}
	if a+uint64(n) <= uint64(len(m.ram)) {
		return m.ram[a : a+uint64(n)], nil
	}
	// The BABE adapter exposes one little-endian control/address word.
	if a >= 0xd0000000 && a+uint64(n) <= 0xd0000004 {
		return m.ethernetControl[a-0xd0000000 : a-0xd0000000+uint64(n)], nil
	}
	if a >= 0xfe000000 && a+uint64(n) <= 0xfe000020 {
		return m.idprom[a-0xfe000000 : a-0xfe000000+uint64(n)], nil
	}
	if a >= todBase && a+uint64(n) <= todBase+8 {
		m.tod.sync(m.cycles)
		return m.tod.registers[a-todBase : a-todBase+uint64(n)], nil
	}
	if a >= 0xfd000000 && a+uint64(n) <= 0xfd000000+uint64(len(m.nvram)) {
		return m.nvram[a-0xfd000000 : a-0xfd000000+uint64(n)], nil
	}
	if a >= monitorBase {
		return m.monitor[a-monitorBase : a-monitorBase+uint64(n)], nil
	}
	return nil, fmt.Errorf("sun386i: unmapped physical address %#x", a)
}

// Four 4 MiB memory boards occupy the four MCR apertures. The Kali
// board ID is zero. Parity control and cache control are at +4 and +16.
func (m *Machine) memoryBoard(a uint64) (*[2]byte, uint64) {
	if a < 0xf0000000 || a >= 0xf8000000 {
		return nil, 0
	}
	off := a - 0xf0000000
	return &m.memoryBoards[off>>25], off & 0x1ffffff
}

// A cycle to an unpopulated expansion device times out on the local memory bus.
// The adapter latches M/IO, D/C, and W/R for the NMI handler.
func (m *Machine) emptySlot(a uint64, write, execute bool) bool {
	switch {
	case a >= 0xa0000000 && a < 0xa0001000: // keyboard/mouse SCC on the display board
	case a >= 0xa0200000 && a < 0xa0300000: // monochrome frame buffer
	case a >= 0xa0400000 && a < 0xa0500000: // color frame buffer
	case a >= 0xc0000000 && a < 0xc0010000: // optional Weitek coprocessor
	default:
		return false
	}
	if m.systemControl&0x40 != 0 {
		m.systemControl = m.systemControl&0x1ff | 0x8200
		if !execute {
			m.systemControl |= 0x400
		}
		if write {
			m.systemControl |= 0x800
		}
		m.busNMI = m.systemControl&0x80 != 0
	}
	return true
}

func (m *Machine) Read(a uint64, n int, execute bool) (uint64, error) {
	if !execute && n == 1 && a >= 0xfc000000 && a <= 0xfc00000c && a&3 == 0 {
		var b [1]byte
		err := m.serial.Access((a-0xfc000000)/2, b[:], false, &m.console)
		return uint64(b[0]), err
	}
	if m.emptySlot(a, false, execute) {
		return ^uint64(0) >> (64 - 8*n), nil
	}
	if n == 1 && !execute {
		if bank, reg := m.interruptPort(a); bank != nil {
			value := bank.read(reg)
			if reg == 0 && !bank.readService {
				for i := range m.interrupts {
					if bank == &m.interrupts[i] {
						value |= m.cascade(i)
						break
					}
				}
			}
			if reg == 2 {
				m.interrupts[0].request &^= 4
			}
			return uint64(value), nil
		}
	}
	if !execute && (n == 1 || n == 2) {
		if board, off := m.memoryBoard(a); board != nil {
			switch off {
			case 0:
				return 0, nil
			case 4:
				return uint64(board[0]), nil
			case 16:
				return uint64(board[1]), nil
			}
		}
	}
	if !execute && a == 0xf8000000 && n == 2 {
		return uint64(m.systemControl), nil
	}
	if a == 0xf9000000 && (n == 1 || n == 2) && !execute {
		return uint64(m.diagnosticLEDs), nil
	}
	if a == 0xfa000000 && n == 2 && !execute {
		return uint64(m.diagB), nil
	}
	if n == 1 && !execute && (a == scsiBase || a == scsiBase+4) {
		return uint64(m.scsi.Port(m, a == scsiBase+4, 0, false)), nil
	}
	if !execute && n == 1 && a >= 0xb0000000 && a <= 0xb00000ff {
		var v byte
		if ok, err := m.timerAccess(byte(a), &v, false); ok {
			return uint64(v), err
		}
		reg := byte(a)
		bank := &m.dma[0]
		if reg >= 0xc0 {
			reg -= 0xc0
			bank = &m.dma[1]
		}
		switch reg {
		case 8:
			status := bank.request<<4 | bank.terminal
			bank.terminal = 0
			return uint64(status), nil
		case 9:
			return uint64(bank.request), nil
		case 0x19:
			return uint64(bank.chainRequest), nil
		case 15:
			return uint64(bank.mask), nil
		}
		if m.dmaAccess(byte(a), &v, false) {
			return uint64(v), nil
		}
	}
	b, err := m.memory(a, n)
	if err != nil {
		return 0, err
	}
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, nil
}

func (m *Machine) Write(a uint64, n int, v uint64) error {
	if a >= todBase && a < todBase+8 && n > 0 && uint64(n) <= todBase+8-a {
		for i := 0; i < n; i++ {
			m.tod.write(m.cycles, int(a-todBase)+i, byte(v))
			v >>= 8
		}
		return nil
	}
	if n == 1 && a >= 0xfc000000 && a <= 0xfc00000c && a&3 == 0 {
		return m.serial.Access((a-0xfc000000)/2, []byte{byte(v)}, true, &m.console)
	}
	if m.emptySlot(a, true, false) {
		return nil
	}
	if n == 1 {
		if bank, reg := m.interruptPort(a); bank != nil {
			if reg == 1 && bank.init == 2 {
				m.interrupts[0].request |= 4
			}
			bank.write(reg, byte(v))
			return nil
		}
	}
	if n == 1 {
		if board, off := m.memoryBoard(a); board != nil {
			switch off {
			case 4:
				board[0] = byte(v)
				return nil
			case 16:
				board[1] = byte(v)
				return nil
			}
		}
	}
	if a == 0xf8000000 && n == 2 {
		m.systemControl = m.systemControl&0xff00 | uint16(v)&0xff
		if v&0x40 == 0 {
			m.systemControl &^= 0x9e00
		}
		return nil
	}
	if a == 0xf9000000 && (n == 1 || n == 2) {
		m.diagnosticLEDs = byte(v)
		return nil
	}
	if a == 0xfa000000 && n == 2 {
		m.diagB = uint16(v)
		return nil
	}
	if n == 1 && (a == scsiBase || a == scsiBase+4) {
		m.scsi.Port(m, a == scsiBase+4, byte(v), true)
		return nil
	}
	if a >= 0xb0000000 && a <= 0xb00000ff && n == 1 {
		value := byte(v)
		if ok, err := m.timerAccess(byte(a), &value, true); ok {
			return err
		}
		if m.dmaAccess(byte(a), &value, true) {
			return nil
		}
		bank, reg := 0, byte(a)
		if reg >= 0xc0 {
			bank, reg = 1, reg-0xc0
		}
		if m.dma[bank].write(reg, byte(v)) {
			b := &m.dma[bank]
			if active := b.request &^ b.mask; active != 0 && b.commandI&4 == 0 {
				return fmt.Errorf("sun386i: DMA software request bank %d lines %#x modes %x/%x registers %+v", bank, active, b.mode, b.modeII, m.dmaChannels[bank*4:bank*4+4])
			}
			return nil
		}
	}
	if a >= monitorBase || a >= 0xfe000000 && a < 0xfe000020 {
		return fmt.Errorf("sun386i: write to monitor ROM at %#x", a)
	}
	b, err := m.memory(a, n)
	if err != nil {
		return err
	}
	for i := range b {
		b[i] = byte(v)
		v >>= 8
	}
	return nil
}

func (m *Machine) In(port uint16, size int) uint32 {
	if port == monitorClockPort && size == 4 && m.CPU.PC >= monitorBase {
		return uint32(m.cycles / (cyclesPerSecond / 1000))
	}
	if size == 1 {
		switch port {
		case 0x378:
			return uint32(m.printerData)
		case 0x379:
			return 0x78 // disconnected printer, pulled-up status inputs
		case 0x37a:
			return uint32(m.printerControl)
		}
	}
	if size == 1 && port >= 0x3f0 && port <= 0x3f7 {
		return uint32(m.floppy.Access(m.cycles, cyclesPerSecond/4, uint32(port&7), 0, false))
	}
	m.ioError = fmt.Errorf("sun386i: unimplemented port read %#x (%d bytes)", port, size)
	return 0
}

func (m *Machine) Out(port uint16, size int, v uint32) {
	if size == 1 {
		switch port {
		case 0x378:
			m.printerData = byte(v)
			return
		case 0x37a:
			m.printerControl = byte(v) & 0x1f
			return
		}
	}
	if size == 1 && port >= 0x3f0 && port <= 0x3f7 {
		m.floppy.Access(m.cycles, cyclesPerSecond/4, uint32(port&7), byte(v), true)
		return
	}
	if port == monitorConsolePort && size == 1 && m.CPU.PC >= monitorBase {
		m.console.WriteByte(byte(v))
		return
	}
	m.ioError = fmt.Errorf("sun386i: unimplemented port write %#x = %#x (%d bytes)", port, v, size)
}

func (m *Machine) Step() error {
	if m.ioError != nil {
		return m.ioError
	}
	if m.CPU.PC >= monitorBase+0x1000 && m.CPU.PC < monitorBase+0x1400 {
		return fmt.Errorf("sun386i: monitor exception vector %d, CR2=%#x", (m.CPU.PC-monitorBase-0x1000)/4, m.System.CR[2])
	}
	m.cycles++
	m.clockEdges()
	if m.floppy.Deadline != 0 {
		m.floppy.Tick(m.cycles)
	}
	if m.busNMI {
		m.busNMI = false
		return m.System.Interrupt(2, 0, false)
	}
	if m.scsi.DMAPending() {
		m.scsi.DMA(m)
	}
	m.deviceInterrupts()
	if m.CPU.Flags&x86.FlagIF != 0 && m.System.IRQShadow == 0 {
		if vector, ok := m.acknowledge(); ok {
			m.System.Halted = false
			return m.System.Interrupt(vector, 0, false)
		}
	}
	if m.System.Halted {
		if next := m.nextClockEvent(); m.CPU.Flags&x86.FlagIF != 0 && next > m.cycles {
			m.cycles = next
			return nil
		}
		return io.EOF
	}
	if err := m.CPU.Step(); err != nil {
		return err
	}
	return m.ioError
}
