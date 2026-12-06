package power

import (
	"fmt"
	"sync"
)

// ExternalEngine is an optional pluggable CPU execution engine (for example,
// an in-process r2-compiled Power emulator registered by the host).
type ExternalEngine interface {
	Name() string
	// RunCPU executes up to limit instructions on c (already bounded by the
	// next decrementer deadline) and returns the number of retired instructions.
	RunCPU(m *Machine, c *CPU, limit uint64, breaks bool) uint64
	InvalidatePage(realPage uint64)
	Flush()
	Close()
}

// EngineFactory creates an ExternalEngine bound to a Machine.
type EngineFactory func(m *Machine) (ExternalEngine, error)

var (
	engineMu sync.RWMutex
	engines  = map[string]EngineFactory{}
)

// RegisterEngine registers a named pluggable CPU execution engine.
func RegisterEngine(name string, factory EngineFactory) {
	engineMu.Lock()
	defer engineMu.Unlock()
	engines[name] = factory
}

// SetEngine switches m's execution engine ("", "go", or any registered name).
func (m *Machine) SetEngine(name string) error {
	if m.ext != nil {
		m.ext.Close()
		m.ext = nil
	}
	if name == "" || name == "go" {
		return nil
	}
	engineMu.RLock()
	factory := engines[name]
	engineMu.RUnlock()
	if factory == nil {
		return fmt.Errorf("power: unknown engine %q", name)
	}
	ext, err := factory(m)
	if err != nil {
		return err
	}
	m.ext = ext
	return nil
}

// Engine returns the active execution engine name ("go" for the built-in core).
func (m *Machine) Engine() string {
	if m.ext != nil {
		return m.ext.Name()
	}
	return "go"
}

// External returns the active ExternalEngine, if any.
func (m *Machine) External() ExternalEngine { return m.ext }

// Host-engine accessors so an in-process external engine can operate directly
// on Machine/CPU backing slices without duplicating guest memory or page tables.

func (m *Machine) TagsSlice() []uint64              { return m.tags }
func (m *Machine) SlotVerSlice() []uint32           { return m.slotVer }
func (m *Machine) HPTGen() uint64                   { return m.hptGen }
func (m *Machine) TBOffset() uint64                 { return m.tbOffset }
func (m *Machine) PVR() uint32                      { return m.cfg.PVR }
func (m *Machine) ASMode() bool                     { return m.as }
func (m *Machine) WatchRange() (uint64, uint64)     { return m.watchLo, m.watchHi }
func (m *Machine) Windows() []TranslationWindow     { return m.windows }
func (m *Machine) GuestSegments() []SegmentRange    { return m.guestSegments }
func (m *Machine) UntaggedSegments() []SegmentRange { return m.untaggedSegments }
func (m *Machine) IsMPC8xx() bool                   { return m.isMPC8xx() }
func (m *Machine) HasDeviceBus() bool               { return m.prep != nil || m.cisco2600 != nil }

func (m *Machine) HasPhysicalAlias() bool {
	for _, w := range m.windows {
		if w.PhysicalAlias {
			return true
		}
	}
	return false
}

// OtherReservation reports whether another CPU holds an active reservation.
// single is true when exactly one other CPU holds a reservation (with its
// 128-byte granule in granule); multi is true when two or more others do.
func (m *Machine) OtherReservation(c *CPU) (granule uint64, single, multi bool) {
	if !m.reservations {
		return 0, false, false
	}
	for _, o := range m.CPUs {
		if o != c && o.resValid {
			if single {
				return 0, false, true
			}
			single = true
			granule = o.resAddr >> 7
		}
	}
	return granule, single, false
}

// AddInstructions advances both machine and CPU retired instruction counts.
func (m *Machine) AddInstructions(c *CPU, n uint64) {
	m.instructions += n
	c.Instructions += n
}

// SetReservationsHint marks that a CPU has acquired a reservation.
func (m *Machine) SetReservationsHint() { m.reservations = true }

// NotifyStore updates tags, store watches, other-CPU reservations and JIT
// code-page invalidation for a real store performed by an external engine.
func (m *Machine) NotifyStore(c *CPU, real uint64, size int) {
	m.stored(c, real, size)
}

func (c *CPU) Is32BitCore() bool           { return c.is32BitCore() }
func (c *CPU) LegacySegments() bool        { return c.legacySegments() }
func (c *CPU) SegmentRegisters() [16]uint32 { return c.segmentRegisters }
func (c *CPU) MPC8xxActive() bool          { return c.mpc8xx.active }

// StepOne runs a single instruction on the built-in Go reference interpreter.
func (c *CPU) StepOne() { c.step() }

// Synced reports whether the last instruction set the CPU sync flag.
func (c *CPU) Synced() bool { return c.sync }

// SetSync sets the CPU sync flag.
func (c *CPU) SetSync(v bool) { c.sync = v }

// Stopped reports whether the CPU has a pending stop reason.
func (c *CPU) Stopped() bool { return c.stop != nil }

// Yielded reports whether the CPU yielded its quantum.
func (c *CPU) Yielded() bool { return c.yielded }

// SetReservation sets the CPU's load-and-reserve state.
func (c *CPU) SetReservation(valid bool, addr uint64, size int) {
	c.resValid = valid
	c.resAddr = addr
	c.resSize = size
	if valid {
		c.m.reservations = true
	}
}

// ReservationSize returns the active reservation access size in bytes.
func (c *CPU) ReservationSize() int { return c.resSize }

// InternalCounters returns the unexported timing/SPR counter fields.
func (c *CPU) InternalCounters() (ctrl, icOff, vtbOff, purrOff, spurrOff uint64, decAt int64, tlbGen uint64) {
	return c.ctrl, c.icOffset, c.vtbOffset, c.purrOffset, c.spurrOffset, c.decAt, c.tlbGen
}

// SetInternalCounters updates the unexported timing/SPR counter fields.
func (c *CPU) SetInternalCounters(ctrl, icOff, vtbOff, purrOff, spurrOff uint64, decAt int64, tlbGen uint64) {
	c.ctrl, c.icOffset, c.vtbOffset, c.purrOffset, c.spurrOffset = ctrl, icOff, vtbOff, purrOff, spurrOff
	c.decAt = decAt
	c.tlbGen = tlbGen
}

// SLBValidMask returns the 64-bit mask of valid SLB entries.
func (c *CPU) SLBValidMask() uint64 { return c.slbValid }

// SetSLBValidMask sets the 64-bit mask of valid SLB entries.
func (c *CPU) SetSLBValidMask(mask uint64) { c.slbValid = mask }

// InvalidateTLB increments the CPU's local TLB generation.
func (c *CPU) InvalidateTLB() { c.tlbGen++ }

// SyncVSRFromFPR keeps VSR[0..31][0] aligned with canonical FPR[0..31].
func (c *CPU) SyncVSRFromFPR() {
	for i := 0; i < 32; i++ {
		c.VSR[i][0] = c.FPR[i]
	}
}
