package sun386i

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tinyrange/trex/block"
	"j5.nz/cc/hypervisor"
	"j5.nz/cc/hypervisor/x86state"
)

// BootCC boots from the monitor handoff using CrumbleCracker's hardware CPU,
// with the same physical devices and interrupt arbitration as the software CPU.
func BootCC(ctx context.Context, disk block.Device, marker string) (*Machine, error) {
	m, err := New(disk)
	if err != nil {
		return nil, err
	}
	cpu, err := hypervisor.NewX86Board(ctx)
	if err != nil {
		return nil, err
	}
	defer cpu.Close()
	ram, err := cpu.MapRAM(0, uint64(len(m.ram)))
	if err != nil {
		return nil, err
	}
	original := m.ram
	copy(ram, original)
	m.ram = ram
	defer func() { copy(original, ram); m.ram = original }()
	rom, err := cpu.MapRAM(monitorBase, uint64(len(m.monitor)))
	if err != nil {
		return nil, err
	}
	copy(rom, m.monitor)
	s, err := cpu.SystemRegisters()
	if err != nil {
		return nil, err
	}
	s.Ds = x86state.Segment{Selector: 16, Limit: 0xffffffff, Type: 3, Present: 1, S: 1, Db: 1, G: 1}
	s.Es, s.Ss, s.Fs, s.Gs, s.Cs = s.Ds, s.Ds, s.Ds, s.Ds, s.Ds
	s.Cs.Selector, s.Cs.Type = 8, 11
	s.Gdt = x86state.DescriptorTable{Base: m.System.GDTR.Base, Limit: m.System.GDTR.Limit}
	s.Idt = x86state.DescriptorTable{Base: m.System.IDTR.Base, Limit: m.System.IDTR.Limit}
	s.Cr0, s.Cr3 = m.System.CR[0], m.System.CR[3]
	if err = cpu.SetSystemRegisters(s); err != nil {
		return nil, err
	}
	if err = cpu.SetRegisters(x86state.Registers{Rip: m.CPU.PC, Rsp: m.CPU.R[4], Rflags: 2}); err != nil {
		return nil, err
	}
	started := time.Now()
	markerBytes := []byte(marker)
	var last hypervisor.X86Exit
	for ctx.Err() == nil {
		m.cycles = uint64(time.Since(started)/time.Microsecond) * (cyclesPerSecond / 1000000)
		m.clockEdges()
		m.floppy.Tick(m.cycles)
		if m.scsi.DMAPending() {
			m.scsi.DMA(m)
		}
		m.deviceInterrupts()
		if m.busNMI {
			m.busNMI = false
			if err := cpu.InjectVector(2, true); err != nil {
				return nil, err
			}
		}
		pending := m.interrupts[0].pending(m.cascade(0)) != 8
		if cpu.RequestInterruptWindow(pending) && pending {
			v, ok := m.acknowledge()
			if ok {
				cpu.RequestInterruptWindow(false)
				if err := cpu.InjectVector(v, false); err != nil {
					return nil, err
				}
			}
		}
		slice, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		exit, err := cpu.RunUntil(slice, func(e hypervisor.X86Exit) (bool, error) {
			// The boot loader transfers every SCSI byte through programmed I/O.
			// Keep consecutive SCSI exits on the owning vCPU thread.
			if e.Reason != hypervisor.X86ExitMMIO || (e.Address != scsiBase && e.Address != scsiBase+4) || m.scsi.DMAPending() {
				return false, nil
			}
			if e.Write {
				return true, m.Write(e.Address, int(e.Size), unpackLE(e.Data))
			}
			v, err := m.Read(e.Address, int(e.Size), false)
			if err == nil {
				cpu.CompleteMMIORead(v, uint32(e.Size))
			}
			return true, err
		})
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		if err != nil {
			return nil, err
		}
		last = exit
		size := int(exit.Size)
		switch exit.Reason {
		case hypervisor.X86ExitIRQWindow:
		case hypervisor.X86ExitHLT:
			time.Sleep(100 * time.Microsecond)
		case hypervisor.X86ExitMMIO:
			if exit.Write {
				err = m.Write(exit.Address, size, unpackLE(exit.Data))
			} else {
				var v uint64
				v, err = m.Read(exit.Address, size, false)
				if err == nil {
					cpu.CompleteMMIORead(v, uint32(size))
				}
			}
		case hypervisor.X86ExitIO:
			if exit.Port == monitorConsolePort || exit.Port == monitorClockPort {
				r, e := cpu.Registers()
				if e != nil {
					return nil, e
				}
				m.CPU.PC = r.Rip
			}
			for i := 0; i < len(exit.Data); i += size {
				data := exit.Data[i : i+size]
				if exit.Write {
					m.Out(exit.Port, size, uint32(unpackLE(data)))
				} else {
					v := m.In(exit.Port, size)
					for j := range data {
						data[j] = byte(v >> (8 * j))
					}
				}
			}
			err = m.ioError
		default:
			err = fmt.Errorf("CPU exit %d", exit.Reason)
		}
		if err != nil {
			r, _ := cpu.Registers()
			return nil, fmt.Errorf("Sun386i at %#x: %w; console %q", r.Rip, err, m.console.String())
		}
		if bytes.Contains(m.console.Bytes(), markerBytes) {
			return m, nil
		}
	}
	r, _ := cpu.Registers()
	s, _ = cpu.SystemRegisters()
	return nil, fmt.Errorf("Sun386i PC=%#x CS=%#x base=%#x SP=%#x EFLAGS=%#x CR2=%#x CR3=%#x last exit=%d mmio=%#x port=%#x SCSI=%x: %w; console %q", r.Rip, s.Cs.Selector, s.Cs.Base, r.Rsp, r.Rflags, s.Cr2, s.Cr3, last.Reason, last.Address, last.Port, m.scsi.Registers, ctx.Err(), m.console.String())
}
func unpackLE(data []byte) uint64 {
	var v uint64
	for i, b := range data {
		v |= uint64(b) << (8 * i)
	}
	return v
}
