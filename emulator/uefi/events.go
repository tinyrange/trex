package uefi

import (
	"errors"
	"time"
)

// UEFI event types and timer delays.
const (
	evtTimer        = 0x80000000
	evtNotifyWait   = 0x00000100
	evtNotifySignal = 0x00000200
	timerCancel     = 0
	timerPeriodic   = 1
	timerRelative   = 2
)

// event is a boot-services event. Timers run on the firmware's own clock,
// which advances only while the guest stalls or waits, so loaders see
// deterministic timeouts. Notification functions are recorded but never
// called: the firmware does not run guest callbacks.
type event struct {
	kind     uint32
	signaled bool
	due      time.Duration // zero when no timer is armed
	period   time.Duration
}

type events struct {
	clock time.Duration
	next  uint64
	table map[uint64]*event
}

// keyEvent is the console input protocol's WaitForKey handle.
func (f *Firmware) keyEvent() uint64 { return f.machine.ramBase + 0xf00 }

func (f *Firmware) advance(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	f.events.clock += d
	for _, e := range f.events.table {
		f.expire(e)
	}
	if f.stall == nil {
		return nil
	}
	return f.stall(d)
}

func (f *Firmware) expire(e *event) {
	if e.due == 0 || e.due > f.events.clock {
		return
	}
	e.signaled = true
	if e.period > 0 {
		for e.due <= f.events.clock {
			e.due += e.period
		}
	} else {
		e.due = 0
	}
}

// eventCall implements the event services. It reports false for services it
// does not own.
func (f *Firmware) eventCall(name string, a [10]uint64) (uint64, bool, error) {
	m := f.machine
	if f.events.table == nil {
		f.events.table = map[uint64]*event{}
		f.events.next = 0xe7e40000
	}
	switch name {
	case "CreateEvent", "CreateEventEx":
		kind, out := uint32(a[0]), a[4]
		if name == "CreateEventEx" {
			out = a[5]
		}
		if out == 0 || kind&(evtNotifyWait|evtNotifySignal) == evtNotifyWait|evtNotifySignal {
			return invalidParameter, true, nil
		}
		f.events.next += 16
		f.events.table[f.events.next] = &event{kind: kind}
		m.u64(out, f.events.next)
		return 0, true, m.err
	case "CloseEvent":
		if _, ok := f.events.table[a[0]]; !ok {
			return invalidParameter, true, nil
		}
		delete(f.events.table, a[0])
		return 0, true, nil
	case "SignalEvent":
		e, ok := f.events.table[a[0]]
		if !ok {
			return invalidParameter, true, nil
		}
		e.signaled = true
		return 0, true, nil
	case "SetTimer":
		e, ok := f.events.table[a[0]]
		if !ok || e.kind&evtTimer == 0 {
			return invalidParameter, true, nil
		}
		delay := time.Duration(a[2]) * 100 * time.Nanosecond
		switch a[1] {
		case timerCancel:
			e.due, e.period = 0, 0
		case timerPeriodic:
			if delay == 0 {
				delay = 100 * time.Nanosecond
			}
			e.due, e.period = f.events.clock+delay, delay
		case timerRelative:
			e.due, e.period = f.events.clock+max(delay, 1), 0
		default:
			return invalidParameter, true, nil
		}
		return 0, true, nil
	case "CheckEvent":
		if a[0] == f.keyEvent() {
			return notReady, true, nil // no keystrokes are queued
		}
		e, ok := f.events.table[a[0]]
		if !ok || e.kind&evtNotifySignal != 0 {
			return invalidParameter, true, nil
		}
		f.expire(e)
		if !e.signaled {
			return notReady, true, nil
		}
		e.signaled = false
		return 0, true, nil
	case "WaitForEvent":
		return f.waitForEvent(a[0], a[1], a[2])
	}
	return 0, false, nil
}

// waitForEvent advances the firmware clock to the earliest armed timer among
// the events and returns the first signaled one. Waiting only on keyboard
// input, which never arrives, advances in short stalls until cancelled.
func (f *Firmware) waitForEvent(count, list, index uint64) (uint64, bool, error) {
	m := f.machine
	if count == 0 || list == 0 || index == 0 || count > 1024 {
		return invalidParameter, true, nil
	}
	handles := make([]uint64, count)
	for i := range handles {
		handles[i] = m.read64(list + 8*uint64(i))
	}
	if m.err != nil {
		return 0, true, m.err
	}
	for {
		var earliest time.Duration
		for i, h := range handles {
			if h == f.keyEvent() {
				continue
			}
			e, ok := f.events.table[h]
			if !ok || e.kind&evtNotifySignal != 0 {
				m.u64(index, uint64(i))
				return invalidParameter, true, m.err
			}
			f.expire(e)
			if e.signaled {
				e.signaled = false
				m.u64(index, uint64(i))
				return 0, true, m.err
			}
			if e.due != 0 && (earliest == 0 || e.due < earliest) {
				earliest = e.due
			}
		}
		step := 50 * time.Millisecond
		if earliest != 0 {
			step = earliest - f.events.clock
		} else if f.stall == nil {
			return 0, true, errors.New("WaitForEvent would wait forever: no timer is armed and no input can arrive")
		}
		if err := f.advance(step); err != nil {
			return 0, true, err
		}
	}
}
