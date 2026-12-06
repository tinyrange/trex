package power

import (
	"archive/zip"
	"debug/elf"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	ziparchive "github.com/tinyrange/trex/archive/zip"
	"github.com/tinyrange/trex/binary/elfmeta"
	"github.com/tinyrange/trex/emulator/uart16550"
	"github.com/tinyrange/trex/filesystem/ciscoflash"
)

const cisco2600DefaultConfig = 0x2102

type cisco2600ROMMonitor struct {
	active, started    bool
	prompt             uint64
	line               [256]byte
	length             int
	skipLF             bool
	overlong           bool
	config, nextConfig uint16
}

// StartCisco2600Monitor starts the replacement bootstrap on a cold machine.
// interrupt enters the shell as a console break would during power-on.
func (m *Machine) StartCisco2600Monitor(interrupt bool) error {
	b := m.cisco2600
	if b == nil || b.flash == nil || m.instructions != 0 || b.rommon.started {
		return fmt.Errorf("power: ROM monitor requires a fresh Cisco 2600 with system flash")
	}
	b.startMonitor(m, interrupt)
	return nil
}

func (b *cisco2600Board) startMonitor(m *Machine, interrupt bool) {
	b.rommon.started = true
	b.rommon.active = true
	b.console = append(b.console, "\r\nTrex Cisco 2600 Bootstrap\r\n"...)
	if !interrupt && b.rommon.config&15 != 0 {
		b.tryFlashBoot(m, "")
	}
	if b.rommon.active {
		b.monitorPrompt()
	}
}

func (m *Machine) resetCisco2600() error {
	b := m.cisco2600
	board := cisco2600Board{
		console: append(b.console, b.uart[0].TX...), environment: b.environment,
		eeprom: b.eeprom, module: b.module, flash: b.flash, nvram: b.nvram,
		flashGeometry: b.flashGeometry, wics: b.wics,
		rommon: cisco2600ROMMonitor{config: b.rommon.nextConfig, nextConfig: b.rommon.nextConfig},
		uart:   [2]uart16550.UART{{Attached: true, IRQWithoutOUT2: true}, {IRQWithoutOUT2: true}},
		pci:    cisco2600PCI{slaveBase: [2]uint32{0, 0x04000000}},
	}
	for i, lan := range b.pci.lan {
		if lan.chip != nil {
			lan.chip.Reset()
			board.pci.lan[i] = cisco2600LAN{chip: lan.chip, port: lan.port}
		}
	}
	if board.eeprom != nil {
		board.eeprom.pins(0, 0)
	}
	if board.module != nil {
		board.module.pins(0, 0)
	}
	if board.flash != nil {
		board.flash.resetCommands()
	}
	for i := range board.wics {
		board.wics[i].phase = 0
		board.wics[i].control = [2]byte{}
		board.wics[i].port = [2]byte{}
	}
	*b = board

	jit := m.jit != nil
	m.SetJIT(false)
	clear(m.Mem)
	clear(m.tags)
	clear(m.HPT)
	m.HTAB = nil
	m.hptGen++
	m.reservations = false
	m.tbOffset = 0 - m.instructions*512/uint64(m.cfg.MIPS)
	c := m.CPUs[0]
	*c = CPU{m: m, SPR: map[int]uint64{638: 0x68010000}, decAt: math.MaxInt64}
	if err := m.installCisco2600MonitorVector(); err != nil {
		return err
	}
	m.SetJIT(jit)
	b.startMonitor(m, false)
	return nil
}

func (b *cisco2600Board) monitorPrompt() {
	b.rommon.prompt++
	b.console = fmt.Appendf(b.console, "rommon %d > ", b.rommon.prompt)
}

func (b *cisco2600Board) monitorInput(m *Machine, data []byte) int {
	r := &b.rommon
	for i, ch := range data {
		// Leave room for the result of a command and allow the caller to
		// make progress by draining console output before sending more.
		if len(b.console) > 65536 {
			return i
		}
		if r.skipLF {
			r.skipLF = false
			if ch == '\n' {
				continue
			}
		}
		switch ch {
		case '\r', '\n':
			r.skipLF = ch == '\r'
			b.console = append(b.console, "\r\n"...)
			if r.overlong {
				b.console = append(b.console, "monitor: command too long\r\n"...)
			} else {
				b.monitorCommand(m, strings.TrimSpace(string(r.line[:r.length])))
			}
			r.length, r.overlong = 0, false
			if !r.active {
				if r.skipLF && i+1 < len(data) && data[i+1] == '\n' {
					return i + 2
				}
				return i + 1
			}
			b.monitorPrompt()
		case '\b', 0x7f:
			if r.length > 0 && !r.overlong {
				r.length--
				b.console = append(b.console, "\b \b"...)
			}
		default:
			if ch >= ' ' && ch <= '~' && !r.overlong {
				if r.length == len(r.line) {
					r.overlong = true
					continue
				}
				r.line[r.length] = ch
				r.length++
				b.console = append(b.console, ch)
			}
		}
	}
	return len(data)
}

func (b *cisco2600Board) monitorCommand(m *Machine, line string) {
	word, rest, _ := strings.Cut(line, " ")
	arg := strings.TrimSpace(rest)
	switch word {
	case "":
	case "help", "?":
		b.console = append(b.console, "boot [flash:filename]\r\nconfreg [value]\r\ndev\r\ndir flash:\r\nreset\r\nset\r\nunset NAME\r\nNAME=value\r\n"...)
	case "dev":
		b.console = append(b.console, "flash:  System flash\r\n"...)
	case "dir":
		if arg != "flash:" {
			b.console = append(b.console, "usage: dir flash:\r\n"...)
			return
		}
		if b.flash == nil {
			b.console = append(b.console, "monitor: system flash is absent\r\n"...)
			return
		}
		files, err := ciscoflash.Open(b.flash)
		if err != nil {
			b.console = fmt.Appendf(b.console, "monitor: %v\r\n", err)
			return
		}
		b.console = append(b.console, "File size                 Checksum   File name\r\n"...)
		for _, file := range files {
			if len(b.console) > 64000 {
				b.console = append(b.console, "monitor: directory output limit reached\r\n"...)
				break
			}
			suffix := ""
			if file.Deleted {
				suffix = " (deleted)"
			}
			b.console = fmt.Appendf(b.console, "%d bytes (%#x)  %#04x    %s%s\r\n",
				file.Data.Size(), file.Data.Size(), file.Checksum, file.Name, suffix)
		}
	case "confreg":
		if arg != "" {
			value, err := strconv.ParseUint(arg, 0, 16)
			if err != nil {
				b.console = append(b.console, "usage: confreg [value]\r\n"...)
				return
			}
			b.rommon.config = uint16(value)
			b.rommon.nextConfig = uint16(value)
		}
		b.console = fmt.Appendf(b.console, "Configuration register is %#04x\r\n", b.rommon.config)
	case "b", "boot":
		b.tryFlashBoot(m, arg)
	case "reset":
		b.rommon.prompt = 0
		if b.rommon.config&15 != 0 {
			b.tryFlashBoot(m, "")
		}
	case "set":
		keys := make([]string, 0, len(b.environment))
		for key := range b.environment {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			b.console = fmt.Appendf(b.console, "%s=%s\r\n", key, b.environment[key])
		}
	case "unset":
		delete(b.environment, arg)
	default:
		key, value, assignment := strings.Cut(line, "=")
		if assignment && key != "" && !strings.ContainsAny(key, " \t") {
			if _, exists := b.environment[key]; exists || len(b.environment) < 64 {
				b.environment[key] = value
				return
			}
		}
		b.console = append(b.console, "monitor: unknown command\r\n"...)
	}
}

func (b *cisco2600Board) tryFlashBoot(m *Machine, arg string) {
	if arg == "" && b.rommon.config&15 > 1 {
		// IOS BOOT entries use a device and filename, optionally followed
		// by a retry count. Local flash requires only one attempt per entry.
		for entry := range strings.SplitSeq(b.environment["BOOT"], ";") {
			path, _, _ := strings.Cut(entry, ",")
			if strings.HasPrefix(path, "flash:") && path != "flash:" && b.bootFlash(m, path) == nil {
				return
			}
		}
	}
	if err := b.bootFlash(m, arg); err != nil {
		b.console = fmt.Appendf(b.console, "monitor: %v\r\n", err)
	}
}

func (b *cisco2600Board) bootFlash(m *Machine, arg string) error {
	if b.flash == nil {
		return fmt.Errorf("system flash is absent")
	}
	var target string
	if arg != "" {
		var ok bool
		target, ok = strings.CutPrefix(arg, "flash:")
		if !ok {
			return fmt.Errorf("unsupported boot device %q", arg)
		}
	}
	files, err := ciscoflash.Open(b.flash)
	if err != nil {
		return err
	}
	var last error
	for _, file := range files {
		if file.Deleted || (target != "" && file.Name != target) {
			continue
		}
		entry, err := loadCisco2600FlashIOS(m, file)
		if err != nil {
			last = err
			continue
		}
		cpu := m.CPUs[0]
		cpu.PC, cpu.MSR = entry, MSRIR|MSRDR
		cpu.GPR[1], cpu.GPR[3] = cisco2600RAMAlias+0x7000, 2
		b.flash.resetCommands()
		b.rommon.active = false
		b.console = fmt.Appendf(b.console, "Booting flash:%s\r\n", file.Name)
		return nil
	}
	if last != nil {
		return last
	}
	return fmt.Errorf("no bootable file found on flash:")
}

func loadCisco2600FlashIOS(m *Machine, file ciscoflash.Entry) (uint64, error) {
	sum, err := ciscoflash.Checksum(file.Data)
	if err != nil {
		return 0, err
	}
	if sum != file.Checksum {
		return 0, fmt.Errorf("flash:%s checksum mismatch", file.Name)
	}
	wrapper, err := zip.NewReader(file.Data, file.Data.Size())
	if err != nil {
		return 0, fmt.Errorf("flash:%s: %w", file.Name, err)
	}
	if len(wrapper.File) != 1 || wrapper.File[0].Method != zip.Deflate {
		return 0, fmt.Errorf("flash:%s: expected one deflated IOS payload", file.Name)
	}
	member := ziparchive.NewEntry(wrapper.File[0])
	if member.Size() <= 0 || member.Size() > int64(len(m.Mem)) {
		return 0, fmt.Errorf("flash:%s: payload does not fit RAM", file.Name)
	}
	image, err := elfmeta.Open(member, elfmeta.Options{ProgramHeadersOnly: true})
	if err != nil {
		return 0, err
	}
	if image.Class != elf.ELFCLASS32 || image.LittleEndian || image.Machine != 0x2b ||
		image.Entry != cisco2600RAMAlias+0x8000 {
		return 0, fmt.Errorf("flash:%s: expected a big-endian ELF32 Cisco 2600 payload", file.Name)
	}
	entryLoaded := false
	for _, span := range image.Segments {
		if span.Vaddr < cisco2600RAMAlias+0x8000 || span.Vaddr-cisco2600RAMAlias+span.Memsz > uint64(len(m.Mem)) {
			return 0, fmt.Errorf("flash:%s: load segment outside RAM", file.Name)
		}
		if span.Flags&elf.PF_X != 0 && span.Vaddr <= image.Entry && image.Entry+4 <= span.Vaddr+span.Filesz {
			entryLoaded = true
		}
	}
	if !entryLoaded {
		return 0, fmt.Errorf("flash:%s: entry outside executable payload", file.Name)
	}
	if err := member.Verify(); err != nil {
		return 0, err
	}
	var chunk [64 << 10]byte
	for _, span := range image.Segments {
		address := span.Vaddr - cisco2600RAMAlias
		for offset := uint64(0); offset < span.Filesz; {
			n := min(uint64(len(chunk)), span.Filesz-offset)
			if _, err := member.ReadAt(chunk[:n], int64(span.Off+offset)); err != nil {
				return 0, err
			}
			if err := m.WriteReal(address+offset, chunk[:n]); err != nil {
				return 0, err
			}
			offset += n
		}
		// Attached RAM starts zero-filled. Clear BSS if a preceding flash
		// attempt wrote overlapping pages before reporting a read error.
		clear(m.Mem[address+span.Filesz : address+span.Memsz])
	}
	return image.Entry, nil
}
