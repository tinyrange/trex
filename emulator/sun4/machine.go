// Package sun4 models a Sun-4/260 workstation's memory map and monitor.
package sun4

import (
	"encoding/binary"
	"fmt"
	"github.com/tinyrange/trex/emulator/i82586"
	"github.com/tinyrange/trex/vmm/ethernet"
	"io"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
	"github.com/tinyrange/trex/emulator/intersil7170"
	"github.com/tinyrange/trex/emulator/sparc"
	"github.com/tinyrange/trex/emulator/sunsc"
	"github.com/tinyrange/trex/emulator/sunsi"
	"github.com/tinyrange/trex/emulator/z8530"
)

const pageSize = 8192

type diskAdapter interface {
	Read(uint64, []byte) error
	Write(uint64, []byte) error
	Interrupt() bool
	Vector() byte
}

type Bus struct {
	adapter         diskAdapter
	si              *sunsi.Controller
	cacheTags       [8192]uint32
	clock           intersil7170.Clock
	serial          [2]z8530.Port
	interrupt       byte
	ethernetControl byte
	ethernet        *i82586.Controller
	ethernetPolls   uint32
	eeprom          [2048]byte
	memerr          [8]byte
	ecc             [16]byte
	cpu.Memory
	disk                            block.Device
	console                         io.Writer
	segments                        [16][4096]uint16
	pages                           [512][32]uint32
	context, enable, busError, leds byte
	id                              [32]byte
	user                            bool
}

func NewBus(memory cpu.Memory, disk block.Device, console io.Writer, controller string) (*Bus, error) {
	b := &Bus{Memory: memory, disk: disk, console: console, enable: 0xa0}
	b.clock = intersil7170.New()
	b.serial[1].InitializeConsole()
	b.ecc[3] = 0xc0
	if b.console == nil {
		b.console = io.Discard
	}
	b.id = [32]byte{1, 0x21, 2, 0, 0, 0, 0, 1, 14: 1}
	for _, v := range b.id[:15] {
		b.id[15] ^= v
	}
	for ctx := range b.segments {
		for i := range b.segments[ctx] {
			b.segments[ctx][i] = 511
		}
	}
	for i := 0; i < 4; i++ {
		b.segments[0][4092+i] = uint16(500 + i)
	}
	// The monitor retains a clock mapping alongside its RAM and vectors.
	const clockVA = 0xffe84000
	group := 480 + ((clockVA - 0xffd00000) >> 18)
	b.segments[0][clockVA>>18&4095] = uint16(group)
	b.pages[group][clockVA>>13&31] = 0xf4000000 | (0xf3000000 / pageSize)
	var err error
	switch controller {
	case "sc":
		b.adapter, err = sunsc.New(disk, b.dmaCycle)
	case "si":
		b.si, err = sunsi.New(disk, b.dmaCycle)
		b.adapter = b.si
	default:
		return nil, fmt.Errorf("sun4: unknown disk controller %q", controller)
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bus) dmaCycle(offset uint32, data []byte, access cpu.Access) error {
	if b.enable&0x20 == 0 || uint64(offset)+uint64(len(data)) > 1<<20 {
		return fmt.Errorf("sun4: invalid or disabled DVMA window")
	}
	const base = 0xfff00000
	for i := 0; i < len(data); {
		va := base + offset + uint32(i)
		pte := b.pages[b.segments[0][va>>18&4095]][va>>13&31]
		if pte>>31 == 0 || pte&(3<<26) != 0 || pte&0x7ffff >= 16<<20/pageSize || access == cpu.Write && pte&0x40000000 == 0 {
			return fmt.Errorf("sun4: invalid DVMA translation at %#x PTE %#x", va, pte)
		}
		i += min(len(data)-i, pageSize-int(va%pageSize))
	}
	ctx, user := b.context, b.user
	b.context, b.user = 0, false
	defer func() { b.context, b.user = ctx, user }()
	return b.cycle(uint64(base+offset), len(data), data, access)
}

func (b *Bus) MapMemory(ram *cpu.AddressSpace, addr uint64, data []byte, access cpu.Access) error {
	end := addr + uint64(len(data))
	pa := addr
	if addr%pageSize != 0 || len(data)%pageSize != 0 {
		return fmt.Errorf("sun4: monitor mapping must contain whole pages")
	}
	switch {
	case addr < 16<<20 && end <= 16<<20:
	case addr >= 0xffd00000 && end <= 0xfff00000:
		pa = 16<<20 + addr - 0xffd00000
	default:
		return fmt.Errorf("sun4: unsupported monitor mapping %#x", addr)
	}
	if err := ram.Map(pa, data, access); err != nil {
		return err
	}
	for i := 0; i < len(data); i += pageSize {
		va := uint32(addr) + uint32(i)
		seg := va >> 18 & 4095
		group := uint16(seg & 63)
		if addr >= 0xffd00000 {
			group = 480 + uint16((va-0xffd00000)>>18)
		}
		b.segments[0][seg] = group
		b.pages[group][va>>13&31] = 0xe0000000 | uint32((pa+uint64(i))/pageSize)
	}
	return nil
}

func (b *Bus) ReadASI(space byte, a uint32, p []byte) error  { return b.asi(space, a, p, false) }
func (b *Bus) WriteASI(space byte, a uint32, p []byte) error { return b.asi(space, a, p, true) }
func (b *Bus) asi(space byte, a uint32, p []byte, write bool) error {
	group := &b.segments[b.context][a>>18&4095]
	switch {
	case space == 2 && a == 0x70000000 && len(p) == 1:
		if write {
			b.leds = p[0]
		} else {
			p[0] = b.leds
		}
	case space == 2 && a == 0xe0000005 && !write && len(p) == 1:
		if !b.adapter.Interrupt() {
			return b.fault(a, 0x20)
		}
		p[0] = b.adapter.Vector()
	case space == 2 && a >= 0x80000000 && a < 0x80020000 && a&15 == 0 && len(p) == 4:
		tag := &b.cacheTags[(a-0x80000000)>>4]
		if write {
			*tag = binary.BigEndian.Uint32(p)
		} else {
			binary.BigEndian.PutUint32(p, *tag)
		}
	case space >= 0xc && space <= 0xe && write && len(p) == 4:
		// All memory cycles are coherent without a virtual address cache.
		return nil
	case space == 2 && a < 32 && !write && len(p) == 1:
		p[0] = b.id[a]
	case space == 2 && len(p) == 1 && (a == 0x30000000 || a == 0x40000000):
		v := &b.enable
		if a == 0x30000000 {
			v = &b.context
		}
		if write {
			*v = p[0]
			b.context &= 15
		} else {
			p[0] = *v
		}
	case space == 2 && a == 0x60000000 && !write && len(p) == 1:
		p[0], b.busError = b.busError, 0
	case space == 3 && len(p) == 2:
		if write {
			*group = binary.BigEndian.Uint16(p) & 511
		} else {
			binary.BigEndian.PutUint16(p, *group)
		}
	case space == 4 && len(p) == 4:
		pte := &b.pages[*group][a>>13&31]
		if write {
			*pte = binary.BigEndian.Uint32(p)
		} else {
			binary.BigEndian.PutUint32(p, *pte)
		}
	default:
		return fmt.Errorf("sun4: unsupported ASI %#x at %#x size %d write %t", space, a, len(p), write)
	}
	return nil
}

func (b *Bus) SetSupervisor(super bool) { b.user = !super }
func (b *Bus) fault(a uint32, status byte) error {
	b.busError = status
	// Sun-4/200 records the faulting VA in the onboard memory error
	// registers, separately from the control-space bus-error status.
	binary.BigEndian.PutUint32(b.memerr[4:], a)
	return &sparc.AccessFault{Address: a, Status: status}
}
func (b *Bus) cycle(address uint64, n int, p []byte, access cpu.Access) error {
	if address > 0xffffffff || n < 0 || uint64(n) > 1<<32-address {
		return fmt.Errorf("sun4: invalid virtual address")
	}
	for check := true; ; check = false {
		for offset := 0; offset < n; {
			a := uint32(address) + uint32(offset)
			entry := &b.pages[b.segments[b.context][a>>18&4095]][a>>13&31]
			if *entry>>31 == 0 {
				return b.fault(a, 0x80)
			}
			if b.user && *entry&0x20000000 != 0 || access == cpu.Write && *entry&0x40000000 == 0 {
				return b.fault(a, 0x40)
			}
			size := min(n-offset, pageSize-int(a%pageSize))
			pa := uint64(*entry&0x7ffff)*pageSize + uint64(a%pageSize)
			var err error
			switch {
			case *entry>>26&3 == 1:
				err = b.obio(pa, size, p, offset, access, check)
				if fault, ok := err.(*sparc.AccessFault); ok {
					return b.fault(a, fault.Status)
				}
			case *entry>>26&3 == 2 && pa >= 0xff200000 && pa < 0xff201000 && access != cpu.Execute:
				addr := pa & 15
				validate := sunsc.Check
				if b.si != nil {
					if pa >= 0xff200800 {
						return b.fault(a, 0x20)
					}
					addr = pa - 0xff200000
					validate = b.si.Check
				}
				if check {
					err = validate(addr, size)
				} else if access == cpu.Write {
					err = b.adapter.Write(addr, p[offset:offset+size])
				} else {
					err = b.adapter.Read(addr, p[offset:offset+size])
				}
			case *entry>>26&3 >= 2:
				return b.fault(a, 0x20)
			case check:
				err = b.Memory.CheckMemory(pa, size, access)
			case access == cpu.Write:
				err = b.Memory.WriteMemory(pa, p[offset:offset+size])
			default:
				err = b.Memory.ReadMemory(pa, p[offset:offset+size], access)
			}
			if err != nil {
				return err
			}
			if !check {
				*entry |= 1 << 25
				if access == cpu.Write {
					*entry |= 1 << 24
				}
			}
			offset += size
		}
		if !check || p == nil {
			return nil
		}
	}
}
func (b *Bus) ReadMemory(a uint64, p []byte, access cpu.Access) error {
	return b.cycle(a, len(p), p, access)
}
func (b *Bus) WriteMemory(a uint64, p []byte) error { return b.cycle(a, len(p), p, cpu.Write) }
func (b *Bus) CheckMemory(a uint64, n int, access cpu.Access) error {
	return b.cycle(a, n, nil, access)
}

// AttachEthernet connects the on-board 82586 (ie0) to a switch port and
// stores the Ethernet address in the ID PROM, where SunOS reads it.
func (b *Bus) AttachEthernet(port ethernet.Endpoint, mac [6]byte) {
	copy(b.id[2:8], mac[:])
	b.id[15] = 0
	for _, v := range b.id[:15] {
		b.id[15] ^= v
	}
	b.ethernet = i82586.New(b.ethernetDMA, port)
}

// ethernetDMA maps the 82586's 24-bit bus onto the top 16 MiB of the
// supervisor address space in context 0, through the MMU, as the Sun-4/2xx
// on-board Ethernet does.
func (b *Bus) ethernetDMA(address uint32, data []byte, write bool) error {
	access := cpu.Read
	if write {
		access = cpu.Write
	}
	ctx, user := b.context, b.user
	b.context, b.user = 0, false
	defer func() { b.context, b.user = ctx, user }()
	return b.cycle(uint64(0xff000000|address&0xffffff), len(data), data, access)
}
