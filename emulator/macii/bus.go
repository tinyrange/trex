// Package macii models the Macintosh II and its related 68K desktops.
package macii

import (
	"encoding/binary"
	"fmt"
	"image"
	"io"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/dp83932"
	"github.com/tinyrange/trex/emulator/m68k"
	"github.com/tinyrange/trex/emulator/ncr5380"
	"github.com/tinyrange/trex/emulator/ncr53c96"
	"github.com/tinyrange/trex/emulator/pic1654"
	"github.com/tinyrange/trex/emulator/via6522"
	"github.com/tinyrange/trex/emulator/z8530"
	"github.com/tinyrange/trex/scsi"
	"github.com/tinyrange/trex/storage"
)

const romSize = 256 << 10

// Bus models the Macintosh II memory map and onboard peripherals and
// connects the NuBus display card and SCSI disk.
type Bus struct {
	memory                    cpu.Memory
	ramSize                   uint64
	rom                       []byte
	quadra700                 bool
	orwell                    orwell
	via                       [2]via6522.VIA
	viaDivider                uint8
	scsiIRQ                   bool
	overlay                   bool
	scsi                      *ncr5380.Chip
	turboSCSI                 *ncr53c96.Chip
	asc                       asc
	ascIRQ                    bool
	scc                       z8530.Port
	sccClock                  uint8
	iwm                       iwm
	video                     *videoCard
	dafb                      *dafb
	sonic                     dp83932.Chip
	boardTicks                uint64
	supervisor                bool
	adb                       adb
	adbFirmware               *adbFirmware
	rtc                       rtc
	secondTicks, retraceTicks uint32
}

func NewBus(memory *cpu.AddressSpace, ramSize uint64, firmware storage.Reader, disk block.Device, videoROM storage.Reader) (*Bus, error) {
	if firmware == nil || firmware.Size() != romSize {
		return nil, fmt.Errorf("macii: expected a 256 KiB Macintosh II ROM")
	}
	if ramSize != 1<<20 && ramSize != 2<<20 && ramSize != 4<<20 && ramSize != 8<<20 {
		return nil, fmt.Errorf("macii: expected 1, 2, 4 or 8 MiB of RAM")
	}
	chip, err := ncr5380.New(disk, scsi.DiskIdentity{Vendor: "TREX", Product: "SCSI DISK", Revision: "1.0"}, 0)
	if err != nil {
		return nil, err
	}
	b := &Bus{memory: memory, ramSize: ramSize, scsi: chip, rom: make([]byte, romSize)}
	if videoROM != nil {
		b.video, err = newVideoCard(videoROM)
		if err != nil {
			return nil, err
		}
	}
	if _, err := io.ReadFull(io.NewSectionReader(firmware, 0, romSize), b.rom); err != nil {
		return nil, err
	}
	if err := memory.Map(0, make([]byte, ramSize), cpu.Read|cpu.Write|cpu.Execute); err != nil {
		return nil, err
	}
	b.ResetPeripherals()
	return b, nil
}

// ResetCPU fetches the initial stack and program counter through
// the power-on overlay. RESET instructions call ResetPeripherals instead.
func (b *Bus) ResetCPU() (*m68k.CPU, error) {
	b.ResetPeripherals()
	b.overlay = true
	p := m68k.New68020()
	if b.quadra700 {
		p = m68k.New68040()
	} else {
		p.Enable68881()
	}
	var vectors [8]byte
	if err := b.ReadMemory(0, vectors[:], cpu.Read); err != nil {
		return nil, err
	}
	if err := p.SetRegister("a7", uint64(binary.BigEndian.Uint32(vectors[:4]))); err != nil {
		return nil, err
	}
	p.SetPC(uint64(binary.BigEndian.Uint32(vectors[4:])))
	return p, nil
}

func (b *Bus) ResetPeripherals() {
	b.via = [2]via6522.VIA{}
	b.viaDivider, b.scsiIRQ = 0, false
	if !b.quadra700 {
		b.overlay = true
		b.scsi.Reset()
	} else {
		b.orwell.reset()
		b.turboSCSI.Reset()
		b.dafb.reset()
		b.sonic.Reset()
	}
	b.iwm = iwm{}
	b.scc = z8530.Port{}
	b.sccClock = 0
	b.scc.SetDisconnected()
	b.asc.reset(b.quadra700)
	b.ascIRQ = false
	b.adb.reset()
	if b.adbFirmware != nil {
		b.adbFirmware.reset()
	}
	b.rtc.resetPins()
	if b.video != nil {
		b.video.reset()
	}
}

// AttachADBFirmware replaces the byte-level modem with its original PIC ROM.
func (b *Bus) AttachADBFirmware(rom storage.Reader) error {
	p, err := pic1654.New(rom)
	if err != nil {
		return err
	}
	b.adbFirmware = &adbFirmware{pic: p}
	b.adbFirmware.reset()
	return nil
}

func (b *Bus) SerialRegisters() (a, other [16]byte, master, pending byte) {
	return b.scc.Registers()
}

func (b *Bus) RecentSerialRegisters() []z8530.RegisterAccess { return b.scc.RecentRegisters() }

const (
	regionRAM = iota
	regionROM
	regionVIA
	regionOpenBus
	regionSCSI
	regionSCSIDMA
	regionIWM
	regionSCC
	regionASC
	regionVideo
	regionTurboSCSI
	regionTurboSCSIDMA
	regionDAFBRAM
	regionDAFBControl
	regionEthernetPROM
	regionSONIC
	regionOrwell
)

func (b *Bus) decode(addr uint64, size int, access cpu.Access) (int, uint64, error) {
	if b.quadra700 {
		return b.decodeQuadra700(addr, size, access)
	}
	if addr <= 0xffffffff && b.via[1].DirectionB&8 != 0 && b.via[1].PortB&8 == 0 {
		addr &= 0xffffff
		switch {
		case addr >= 0xf00000:
			addr = 0x50000000 | addr&0xfffff
		case addr >= 0x900000:
			addr = 0xf0000000 | (addr&0xf00000)<<4 | addr&0xfffff
		case addr >= 0x800000:
			addr = 0x40000000 | addr&0xfffff
		}
	}
	end := addr + uint64(size)
	if size < 0 || end < addr || end > 1<<32 {
		return 0, 0, fmt.Errorf("macii: invalid access at %#08x", addr)
	}
	if (b.overlay && addr < 0x40000000 && end <= 0x40000000) ||
		(addr >= 0x40000000 && addr < 0x50000000 && end <= 0x50000000) {
		if access&cpu.Write != 0 {
			return 0, 0, fmt.Errorf("macii: write to ROM at %#08x", addr)
		}
		return regionROM, addr & (romSize - 1), nil
	}
	if addr < 0x40000000 && end <= 0x40000000 {
		return b.decodeRAM(addr, size, access)
	}
	// The two 16-register VIA windows are mirrored in I/O space. Each
	// register is spaced 512 bytes from the next.
	mmio := addr &^ 0x00f00000
	if mmio >= 0x50000000 && mmio < 0x50004000 && access&cpu.Execute == 0 && (size == 1 || (size == 2 || size == 4) && addr&1 == 0) {
		return regionVIA, (mmio >> 9) & 31, nil
	}
	// Macintosh II places the 5380 on the upper byte lane; A4..A6
	// select the register. Separate aliases pulse DACK for pseudo-DMA.
	if access&cpu.Execute == 0 {
		if mmio >= 0x50004000 && mmio < 0x50006000 && (size == 1 || size == 2 && addr&1 == 0) {
			// Mac II address bits select channel then data/control, the
			// reverse of the Sun port's layout.
			return regionSCC, (mmio&2)<<1 | (mmio&4)>>1, nil
		}
		if mmio >= 0x50014000 && mmio < 0x50016000 && mmio+uint64(size) <= 0x50016000 {
			return regionASC, mmio - 0x50014000, nil
		}
		if mmio >= 0x50016000 && mmio < 0x50018000 && (size == 1 || size == 2 && addr&1 == 0) {
			return regionIWM, (mmio >> 9) & 15, nil
		}
		if mmio >= 0x50010000 && mmio < 0x50012000 && addr&1 == 0 && (size == 1 || size == 2) {
			if (mmio == 0x50010260 && access == cpu.Read) || (mmio == 0x50010200 && access == cpu.Write) {
				return regionSCSIDMA, 1, nil
			}
			return regionSCSI, (mmio >> 4) & 7, nil
		}
		if (mmio == 0x50006000 || mmio == 0x50006060 || mmio >= 0x50012000 && mmio < 0x50014000) &&
			(size == 1 || size == 2 || size == 4) {
			return regionSCSIDMA, uint64(size), nil
		}
	}
	// The stock machine has no factory diagnostic card. The unpopulated
	// test aperture reads as an open bus.
	if addr >= 0x58000000 && end <= 0x59000000 && access == cpu.Read {
		return regionOpenBus, 0, nil
	}
	if addr >= 0xf9000000 && b.video != nil && addr < 0xfa000000 && end <= 0xfa000000 {
		offset := addr & 0xfffff
		if (offset < videoRAMSize && offset+uint64(size) <= videoRAMSize) ||
			(offset >= videoRAMSize && offset+uint64(size) <= 0x100000) {
			return regionVideo, offset, nil
		}
	}
	if addr >= 0x60000000 {
		fc := uint8(1)
		if access&cpu.Execute != 0 {
			fc = 2
		}
		if b.supervisor {
			fc |= 4
		}
		return 0, 0, &m68k.BusError{Address: uint32(addr), FunctionCode: fc, Read: access&cpu.Write == 0,
			Instruction: access&cpu.Execute != 0, Size: size}
	}
	return 0, 0, fmt.Errorf("macii: unimplemented bus access at %#08x (%d bytes, access %d)", addr, size, access)
}

// The GLUE switches to bank B at the boundary set by VIA2 PA7:PA6.
// Each SIMM bank repeats if its fitted RAM is smaller than that window,
// and the pair of windows repeats throughout the physical RAM aperture.
func (b *Bus) decodeRAM(addr uint64, size int, access cpu.Access) (int, uint64, error) {
	bankA := uint64(1 << 20)
	if b.ramSize >= 4<<20 {
		bankA = 4 << 20
	}
	selector := (b.via[1].PortA & b.via[1].DirectionA) >> 6
	window := uint64(1<<20) << (2 * selector)
	offset := addr & (2*window - 1)
	backingSize, base := bankA, uint64(0)
	if offset >= window {
		offset -= window
		backingSize, base = b.ramSize-bankA, bankA
	}
	if backingSize == 0 {
		return regionOpenBus, 0, nil
	}
	offset &= backingSize - 1
	if uint64(size) > backingSize-offset {
		return 0, 0, fmt.Errorf("macii: RAM access crosses a bank boundary at %#08x", addr)
	}
	return regionRAM, base + offset, b.memory.CheckMemory(base+offset, size, access)
}

func (b *Bus) CheckMemory(addr uint64, size int, access cpu.Access) error {
	_, _, err := b.decode(addr, size, access)
	return err
}

func (b *Bus) ReadMemory(addr uint64, dst []byte, access cpu.Access) error {
	region, offset, err := b.decode(addr, len(dst), access)
	if err != nil {
		return err
	}
	switch region {
	case regionRAM:
		return b.memory.ReadMemory(offset, dst, access)
	case regionROM:
		if b.quadra700 && addr >= 0x40000000 {
			b.overlay = false
		}
		mask := uint64(len(b.rom) - 1)
		for i := range dst {
			dst[i] = b.rom[(offset+uint64(i))&mask]
		}
	case regionSCSI:
		clear(dst)
		dst[0] = b.scsi.ReadRegister(offset)
	case regionTurboSCSI:
		for i := range dst {
			dst[i] = b.turboSCSI.ReadRegister((offset + uint64(i)) >> 4)
		}
	case regionTurboSCSIDMA:
		for i := range dst {
			data, err := b.turboSCSI.DMARead()
			if err != nil {
				return err
			}
			dst[i] = data
		}
	case regionDAFBRAM:
		copy(dst, b.dafb.vram[offset:])
	case regionDAFBControl:
		b.dafb.read(offset, dst, b.turboSCSI.DMARequest())
	case regionEthernetPROM:
		prom := quadraEthernetPROM()
		copy(dst, prom[offset:])
	case regionSONIC:
		b.accessSONIC(offset, dst, false)
	case regionOrwell:
		b.orwell.read(offset, dst)
	case regionSCSIDMA:
		var data [4]byte
		for i := range int(offset) {
			v, err := b.scsi.PseudoRead()
			if err != nil {
				return err
			}
			data[i] = v
		}
		copy(dst, data[:])
	case regionSCC:
		var result [1]byte
		if err := b.scc.Access(offset, result[:], false, nil); err != nil {
			return err
		}
		for i := range dst {
			dst[i] = result[0]
		}
	case regionVideo:
		for i := range dst {
			dst[i] = b.video.read(offset + uint64(i))
		}
	case regionASC:
		for i := range dst {
			dst[i] = b.asc.read(offset + uint64(i))
		}
	case regionIWM:
		value := b.iwm.read(offset)
		for i := range dst {
			dst[i] = value
		}
	case regionOpenBus:
		for i := range dst {
			dst[i] = 0xff
		}
	case regionVIA:
		index := offset >> 4
		inA, inB := b.viaPins(index)
		value := b.via[index].Read(uint8(offset&15), inA, inB)
		for i := range dst {
			dst[i] = value
		}
	}
	return nil
}

func (b *Bus) viaPins(index uint64) (portA, portB byte) {
	if index == 0 {
		request := b.adb.requestLine()
		if b.adbFirmware != nil {
			request = b.adbFirmware.request
		}
		if b.quadra700 {
			return 0xc1, request | b.rtc.dataOut
		}
		return 0x81, 0x30 | request | b.rtc.dataOut
	}
	if b.quadra700 {
		portA := byte(0xff)
		if b.dafb.interrupt() {
			portA &^= 0x40
		}
		if b.sonic.Interrupt() {
			portA &^= 1
		}
		return portA, 0xcf
	}
	// No asserted NuBus interrupt lines except the optional display card.
	portA = 0x3f
	if b.video != nil && b.video.irq {
		portA &^= 1
	}
	return portA, 0xcf
}

// VIARegisters returns the current register values without acknowledging
// any interrupts or clearing the shift register's receive flag.
func (b *Bus) VIARegisters() (registers [2][16]byte) {
	for index, adapter := range b.via {
		inA, inB := b.viaPins(uint64(index))
		for register := range registers[index] {
			snapshot := adapter
			registers[index][register] = snapshot.Read(uint8(register), inA, inB)
		}
	}
	return registers
}

func (b *Bus) WriteMemory(addr uint64, src []byte) error {
	region, offset, err := b.decode(addr, len(src), cpu.Write)
	if err != nil {
		return err
	}
	switch region {
	case regionRAM:
		return b.memory.WriteMemory(offset, src)
	case regionSCSI:
		return b.scsi.WriteRegister(offset, src[0])
	case regionTurboSCSI:
		for i, value := range src {
			if err := b.turboSCSI.WriteRegister((offset+uint64(i))>>4, value); err != nil {
				return err
			}
		}
	case regionTurboSCSIDMA:
		for _, value := range src {
			if err := b.turboSCSI.DMAWrite(value); err != nil {
				return err
			}
		}
	case regionDAFBRAM:
		copy(b.dafb.vram[offset:], src)
	case regionDAFBControl:
		b.dafb.write(offset, src)
	case regionSONIC:
		b.accessSONIC(offset, src, true)
	case regionOrwell:
		b.orwell.write(offset, src)
	case regionSCSIDMA:
		for _, v := range src[:offset] {
			if err := b.scsi.PseudoWrite(v); err != nil {
				return err
			}
		}
	case regionSCC:
		return b.scc.Access(offset, src[:1], true, nil)
	case regionVideo:
		b.video.write(offset, src)
	case regionASC:
		for i, value := range src {
			if err := b.asc.write(offset+uint64(i), value); err != nil {
				return err
			}
		}
	case regionIWM:
		b.iwm.write(offset, src[len(src)-1])
	case regionVIA:
		index := offset >> 4
		via := &b.via[index]
		via.Write(uint8(offset&15), src[0])
		if index == 0 {
			if !b.quadra700 {
				b.overlay = via.DirectionA&0x10 == 0 || via.PortA&0x10 != 0
			}
			pins := via.PortB | ^via.DirectionB
			b.adb.setState((pins >> 4) & 3)
			if b.adbFirmware != nil {
				b.adbFirmware.state = (pins >> 4) & 3
			}
			b.rtc.drive(pins)
		}
	}
	return nil
}

// InstructionBoundary advances the board's deterministic clock. A VIA tick
// every four instructions approximates a 783 kHz phi2 clock on a 16 MHz 68020.
func (b *Bus) InstructionBoundary() uint8 {
	b.asc.tick()
	if b.asc.irq && !b.ascIRQ {
		b.via[1].Signal(via6522.CB1)
	}
	b.ascIRQ = b.asc.irq
	// LocalTalk clocks at 230.4 kbit/s against the 3.13344 MHz board time.
	b.sccClock += 5
	if b.sccClock >= 68 {
		b.sccClock -= 68
		b.scc.ClockDisconnectedSDLC()
	}
	// VIA1's 60.15 Hz retrace source is independent of the NuBus
	// video card. Use the same deterministic board time as phi2.
	b.retraceTicks++
	if b.retraceTicks == 52095 {
		b.retraceTicks = 0
		b.via[0].Signal(via6522.CA1)
	}
	b.secondTicks++
	if b.secondTicks == 3133440 {
		b.secondTicks = 0
		b.rtc.seconds++
		b.via[0].Signal(via6522.CA2)
	}
	if b.video != nil {
		wasIRQ := b.video.irq
		b.video.tick()
		if b.video.irq && !wasIRQ {
			b.via[1].Signal(via6522.CA1)
		}
	}
	if b.dafb != nil {
		wasIRQ := b.dafb.interrupt() || b.sonic.Interrupt()
		b.dafb.tick()
		b.boardTicks++
		b.sonic.Tick(b.boardTicks)
		if (b.dafb.interrupt() || b.sonic.Interrupt()) && !wasIRQ {
			b.via[1].Signal(via6522.CA1)
		}
	}
	b.viaDivider = (b.viaDivider + 1) & 3
	if b.adbFirmware != nil {
		b.adbFirmware.tick(&b.via[0])
	}
	if b.viaDivider == 0 {
		if b.adbFirmware == nil {
			b.adb.tick(&b.via[0])
		}
		b.via[0].Tick()
		b.via[1].Tick()
	}
	scsiIRQ := b.scsi != nil && b.scsi.Interrupt() || b.turboSCSI != nil && b.turboSCSI.Interrupt()
	if scsiIRQ && !b.scsiIRQ {
		b.via[1].Signal(via6522.CB2)
	}
	b.scsiIRQ = scsiIRQ
	if b.scc.Interrupt() {
		return 4
	}
	if b.via[1].Interrupt() {
		return 2
	}
	if b.via[0].Interrupt() {
		return 1
	}
	return 0
}

func (b *Bus) SetSupervisor(supervisor bool) { b.supervisor = supervisor }

func (b *Bus) Framebuffer() (*image.RGBA, error) {
	if b.dafb != nil {
		return b.dafb.framebuffer()
	}
	if b.video == nil {
		return nil, fmt.Errorf("macii: no video card is attached")
	}
	return b.video.framebuffer()
}
