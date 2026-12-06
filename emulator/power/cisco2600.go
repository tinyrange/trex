package power

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/tinyrange/trex/emulator/uart16550"
)

const (
	cisco2600RAMAlias = 0x80000000
	cisco2600IOBase   = 0x67400000
	cisco2600UARTBase = 0xffe00000
	// The original image begins at 0x80008000 above the handoff data page.
	cisco2600MonitorVersionAddress = 0x4000
)

// cisco2600Board models the output latches that IOS sets during early board
// initialization. Their addresses and writable bits were observed in IOS.
type cisco2600Board struct {
	control       byte
	output        byte
	console       []byte
	environment   map[string]string
	rommon        cisco2600ROMMonitor
	eeprom        *cisco2600EEPROM
	module        *cisco2600EEPROM
	flash         *cisco2600Flash
	flashGeometry byte
	wicControl    byte
	wics          [2]cisco2600WIC
	uart          [2]uart16550.UART
	siu           mpc8xxSIU
	portA         mpc8xxPortA
	portB         mpc8xxPortB
	portC         mpc8xxPortC
	timer         mpc8xxTimer
	cpmTimers     mpc8xxCPMTimers
	cpic          mpc8xxCPIC
	dma           mpc8xxDMA
	spi           mpc8xxSPI
	scc           [4]mpc8xxSCC
	baudClock     [4]uint32
	serialClock   uint32
	nvram         [cisco2600NVRAMSize]byte
	pci           cisco2600PCI
}

// AttachCisco2600 installs the board's RAM decode and an original, minimal
// monitor entry at the low system-call vector. Unhandled monitor services trap.
func (m *Machine) AttachCisco2600() error {
	if !m.isMPC8xx() || len(m.CPUs) != 1 || m.instructions != 0 || m.cisco2600 != nil {
		return fmt.Errorf("power: Cisco 2600 setup requires a fresh single-core MPC8xx machine")
	}
	ram := uint64(len(m.Mem))
	if ram < 16<<20 || ram > 256<<20 || ram&(ram-1) != 0 {
		return fmt.Errorf("power: Cisco 2600 RAM must be a power of two between 16 and 256 MiB")
	}
	low := TranslationWindow{Size: ram, Write: true, Execute: true}
	high := low
	high.Effective = cisco2600RAMAlias
	high.PhysicalAlias = true
	oldWindows, oldGeneration := m.windows, m.hptGen
	if err := m.MapWindow(low); err != nil {
		return err
	}
	if err := m.MapWindow(high); err != nil {
		m.windows, m.hptGen = oldWindows, oldGeneration
		return err
	}

	// The original monitor executes a Trex host call from its vector and
	// returns with the guest's saved machine state through rfi.
	if err := m.installCisco2600MonitorVector(); err != nil {
		m.windows, m.hptGen = oldWindows, oldGeneration
		return err
	}
	m.cisco2600 = &cisco2600Board{
		environment: make(map[string]string),
		rommon:      cisco2600ROMMonitor{config: cisco2600DefaultConfig, nextConfig: cisco2600DefaultConfig},
		uart:        [2]uart16550.UART{{Attached: true, IRQWithoutOUT2: true}, {IRQWithoutOUT2: true}},
		pci:         cisco2600PCI{slaveBase: [2]uint32{0, 0x04000000}},
	}
	m.CPUs[0].SPR[638] = 0x68010000 // MPC860 internal-memory map base
	return nil
}

func (m *Machine) installCisco2600MonitorVector() error {
	data := binary.BigEndian.AppendUint32(nil, 0x44000022) // sc 1
	data = binary.BigEndian.AppendUint32(data, 0x4c000064) // rfi
	return m.WriteReal(VecSystemCall, data)
}

// SetCisco2621XMMainboard supplies a synthesized 2621XM identity before IOS
// runs its serial EEPROM probe.
func (m *Machine) SetCisco2621XMMainboard() error {
	return m.SetCisco2600Mainboard("2621xm", [6]byte{})
}

func (b *cisco2600Board) clone() *cisco2600Board {
	if b == nil {
		return nil
	}
	copy := *b
	copy.console = slices.Clone(b.console)
	copy.environment = maps.Clone(b.environment)
	copy.flash = b.flash.clone()
	copy.pci.etherSwitch = b.pci.etherSwitch.clone()
	for i, lan := range b.pci.lan {
		if lan.chip != nil {
			chip := *lan.chip
			copy.pci.lan[i].chip = &chip
		}
	}
	if b.eeprom != nil {
		eeprom := *b.eeprom
		copy.eeprom = &eeprom
	}
	if b.module != nil {
		module := *b.module
		copy.module = &module
	}
	copy.uart[0].TX = slices.Clone(b.uart[0].TX)
	return &copy
}

func (b *cisco2600Board) access(c *CPU, address uint64, n int, write bool, value uint64) (uint64, bool) {
	if result, ok := b.accessWIC(address, n, write, value); ok {
		return result, true
	}
	if b.flash != nil {
		if result, ok := b.flash.access(address, n, write, value); ok {
			return result, true
		}
	}
	if result, ok := b.accessNVRAM(address, n, write, value); ok {
		return result, true
	}
	if result, ok := b.pci.access(c, address, n, write, value); ok {
		if b.pci.lan[0].chip != nil {
			b.updateLANInterrupt(c)
		}
		return result, true
	}
	internal := c.SPR[638] & 0xffff0000
	if address >= internal && address-internal < 0x10000 {
		offset := address - internal
		if offset == 0x9c0 && n == 2 && write && (b.spi.command(b.dma.ram[:], uint16(value)) || b.sccCommand(uint16(value))) {
			b.dma.command = uint16(value) &^ 1
			return uint64(b.dma.command), true
		}
		if offset >= 0xa00 && offset < 0xa80 {
			return b.scc[(offset-0xa00)/0x20].access(offset&0x1f, n, write, value)
		}
		if offset >= 0x9f0 && offset < 0xa00 && offset&3 == 0 && n == 4 {
			clock := &b.baudClock[(offset-0x9f0)/4]
			if write {
				*clock = uint32(value)
			}
			return uint64(*clock), true
		}
		if offset == 0xaec && n == 4 {
			if write {
				b.serialClock = uint32(value)
			}
			return uint64(b.serialClock), true
		}
		if result, ok := b.spi.access(offset, n, write, value, func() {
			b.spi.transfer(c.m, b.dma.ram[:], internal, b.wicSPIByte)
		}); ok {
			b.pollCPM(c)
			return result, true
		}
		if result, ok := b.dma.access(offset, n, write, value); ok {
			if write && offset >= 0x910 && offset <= 0x91c {
				b.updateDMAInterrupt(c, 0)
			}
			return result, true
		}
		if result, ok := b.portB.access(offset, n, write, value); ok {
			return result, true
		}
		if result, ok := b.portA.access(offset, n, write, value); ok {
			return result, true
		}
		oldPCSO := b.portC.registers[2]
		if result, ok := b.portC.access(offset, n, write, value); ok {
			if offset == mpc8xxPCSO && write {
				// The board's memory-copy DMA requests are driven active while
				// Port C enables the corresponding DREQ input.
				asserted := uint16(result) &^ oldPCSO
				for channel := range 2 {
					if asserted&(1<<channel) != 0 {
						b.updateDMAInterrupt(c, b.dma.transfer(c.m, channel))
					}
				}
			}
			return result, true
		}
		if result, ok := b.siu.access(c, offset, n, write, value); ok {
			return result, true
		}
		if result, ok := b.cpic.access(offset, n, write, value); ok {
			b.pollCPM(c)
			return result, true
		}
		if result, ok := b.cpmTimers.access(c.m.TB(), offset, n, write, value); ok {
			b.pollCPM(c)
			return result, true
		}
		return b.timer.access(c, &b.siu, offset, n, write, value)
	}
	if address >= cisco2600UARTBase && address < cisco2600UARTBase+16 && n == 1 {
		offset := address - cisco2600UARTBase
		uart := &b.uart[offset/8]
		now := prepTime(c.m.TB())
		var result byte
		var err error
		if write {
			err = uart.Write(int(offset%8), byte(value), now, nil)
		} else {
			result, err = uart.Read(int(offset%8), now)
		}
		b.updateUARTInterrupt(c)
		if err != nil {
			c.Stop("serial", err.Error())
			c.fault = true
		}
		return uint64(result), true
	}
	if n != 1 && n != 2 && n != 4 {
		return 0, false
	}
	var latch *byte
	var mask byte
	switch address {
	case cisco2600IOBase + 0x04: // Interrupt status for unpopulated modules.
		return 0, true
	case cisco2600IOBase + 0x08:
		return uint64(b.lanInterrupts()) << (8 * (n - 1)), true
	case cisco2600IOBase + 0x14:
		latch, mask = &b.control, 0xe0
		if b.module != nil {
			mask |= cisco2600ModuleEnable
		}
	case cisco2600IOBase + 0x1c:
		latch, mask = &b.output, 0x45
		if b.eeprom != nil {
			mask |= ciscoEEPROMSelect
		}
	case cisco2600IOBase + 0x0c:
		value := b.flashGeometry
		for slot, card := range b.wics {
			if card.present {
				value |= 2 << slot
			}
		}
		return uint64(value) << (8 * (n - 1)), true
	case cisco2600IOBase + 0x10:
		if b.flash == nil {
			return 0, true
		}
		shift := 8 * (n - 1)
		if write {
			b.wicSelect(byte(value >> shift))
			b.flash.programVoltage = (value>>shift)&2 != 0
		}
		result := uint64(b.wicControl)
		if b.flash.programVoltage {
			result |= 2
		}
		return result << shift, true
	case cisco2600IOBase + 0x18, cisco2600IOBase + 0x20, cisco2600IOBase + 0x2c, cisco2600IOBase + 0x38, cisco2600IOBase + 0x44:
		return 0, true
	default:
		return 0, false
	}
	shift := 8 * (n - 1)
	if write {
		previous := *latch
		*latch = byte(value>>shift) & mask
		if address == cisco2600IOBase+0x1c && b.selectedEEPROM() != nil {
			b.selectedEEPROM().pins(previous, *latch)
		}
	}
	read := *latch
	if address == cisco2600IOBase+0x1c && b.selectedEEPROM() != nil && b.selectedEEPROM().output {
		read |= ciscoEEPROMOutput
	}
	return uint64(read) << shift, true
}

func (b *cisco2600Board) monitor(c *CPU) {
	selector := uint32(c.GPR[3])
	switch selector {
	case 1: // Write a character to the monitor console.
		if len(b.console) == 65536 {
			c.Stop("console-output", "Cisco 2600 console output is ready")
			c.fault = true
			return
		}
		b.console = append(b.console, byte(c.GPR[4]))
		c.GPR[3] = 0
	case 2: // Bootstrap version in the monitor's packed numeric format.
		c.GPR[3] = 0x0200
	case 4, 0x84:
		c.GPR[3] = uint64(len(c.m.Mem))
	case 6:
		c.GPR[3] = uint64(^b.rommon.config)
	case 7:
		c.GPR[3] = 0x2b
	case 8: // IOS reload after shutdown.
		c.Stop("cisco2600-reset", "")
		c.fault = true
	case 9: // No legacy system-return flags after a direct handoff.
		c.GPR[3] = 0
	case 0x0a: // Return a pointer to the bootstrap version string.
		const release = "\r\nTrex Cisco 2600 Bootstrap, Version 2.0\x00"
		if err := c.m.WriteReal(cisco2600MonitorVersionAddress, []byte(release)); err != nil {
			c.Stop("monitor-service", err.Error())
			c.fault = true
			return
		}
		c.GPR[3] = cisco2600RAMAlias + cisco2600MonitorVersionAddress
	case 0x18: // Total nonvolatile configuration memory in bytes.
		c.GPR[3] = cisco2600NVRAMSize
	case 0x2f: // Monitor-reserved space in addition to the standard header.
		c.GPR[3] = 0
	case 0x1a: // No saved system-return record after a direct boot.
		c.GPR[3] = 0
	case 0x1c:
		c.GPR[3] = uint64(b.rommon.nextConfig)
	case 0x30:
		b.rommon.nextConfig = uint16(c.GPR[4])
		c.GPR[3] = 0
	case 0x2d, 0x2e: // Set or read a monitor environment variable.
		c.GPR[3] = b.environmentCall(c, selector == 0x2d)
	case 0x0d, 0x22, 0x24, 0x25, 0x3e, 0x47:
		// These optional monitor extensions signal unavailability with -1.
		c.GPR[3] = 0xffffffff
	case 0x2c:
		c.GPR[3] = 0
		if b.eeprom != nil {
			cookie := b.eeprom.monitorCookie()
			if !cisco2600MonitorWrite(c, uint64(uint32(c.GPR[4])), cookie[:]) {
				c.GPR[3] = 0xffffffff
			}
		}
	case 0x3b, 0x3c:
		// Start Smart Init with no monitor-supplied I/O memory override.
		c.GPR[3] = 0
	default:
		c.Stop("monitor-service", fmt.Sprintf("Cisco 2600 selector %#x, caller %#x, arguments [%#x %#x %#x]", selector, c.SRR0-4, uint32(c.GPR[4]), uint32(c.GPR[5]), uint32(c.GPR[6])))
		c.fault = true
	}
}

func (b *cisco2600Board) pollCPM(c *CPU) {
	b.cpmTimers.poll(c.m.TB(), &b.cpic)
	if b.spi.event&b.spi.mask != 0 {
		b.cpic.pending |= mpc8xxSPIInterrupt
	} else {
		b.cpic.pending &^= mpc8xxSPIInterrupt
	}
	b.siu.cpmInput = b.cpic.siuInput()
	b.siu.update(c)
}

func (b *cisco2600Board) updateDMAInterrupt(c *CPU, errors uint32) {
	b.cpic.pending |= b.dma.interruptSources() | errors
	b.pollCPM(c)
}

func (b *cisco2600Board) updateUARTInterrupt(c *CPU) {
	b.siu.setIRQ(c, 1, b.uart[0].IRQ || b.uart[1].IRQ)
}

func (b *cisco2600Board) pollUART(c *CPU) error {
	now := prepTime(c.m.TB())
	for i := range b.uart {
		if err := b.uart[i].Poll(now); err != nil {
			return err
		}
	}
	b.updateUARTInterrupt(c)
	return nil
}

// WriteCisco2600Console puts as many bytes in the console UART as the current
// receive FIFO can hold. The caller can deliver any remainder after running IOS.
func (m *Machine) WriteCisco2600Console(data []byte) (int, error) {
	b := m.cisco2600
	if b == nil {
		return 0, fmt.Errorf("power: no Cisco 2600 board attached")
	}
	if b.rommon.active {
		return b.monitorInput(m, data), nil
	}
	u := &b.uart[0]
	count := min(len(data), u.Capacity()-u.RXCount)
	now := prepTime(m.TB())
	for _, value := range data[:count] {
		u.Receive(value, now)
	}
	return count, b.pollUART(m.CPUs[0])
}

// ReadCisco2600Console drains the monitor and UART output buffers.
func (m *Machine) ReadCisco2600Console() ([]byte, error) {
	b := m.cisco2600
	if b == nil {
		return nil, fmt.Errorf("power: no Cisco 2600 board attached")
	}
	data := append(slices.Clone(b.console), b.uart[0].TX...)
	b.console = b.console[:0]
	b.uart[0].TX = b.uart[0].TX[:0]
	return data, b.pollUART(m.CPUs[0])
}
