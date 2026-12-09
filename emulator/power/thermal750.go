package power

import "math"

const (
	thrm1 = 1020
	thrm2 = 1021
	thrm3 = 1022

	thermalCrossed   uint32 = 1 << 31
	thermalSampled   uint32 = 1 << 30
	thermalThreshold uint32 = 0x7f << 23
	thermalBelow     uint32 = 1 << 2
	thermalIRQ       uint32 = 1 << 1
	thermalValid     uint32 = 1 << 0
	thermalEnable    uint32 = 1 << 0
	thermalInterval  uint32 = 0x1fff << 1
	thermalCalibrate uint32 = 0x1f << 25
)

// thermal750 compares programmed thresholds against a deterministic virtual
// junction temperature. The device has no dependency on the host's sensors.
type thermal750 struct {
	threshold [2]uint32
	deadline  [2]int64
	control   uint32
	pending   uint8
}

func (t *thermal750) read(index int, now int64) uint32 {
	if index == 2 {
		return t.control
	}
	t.sample(index, now)
	return t.threshold[index]
}

func (t *thermal750) write(index int, value uint32, now int64, clockHz uint64) {
	if index == 2 {
		t.control = value & (thermalEnable | thermalInterval | thermalCalibrate)
		t.restart(0, now, clockHz)
		if t.deadline[0] != 0 {
			now = t.deadline[0]
		}
		t.restart(1, now, clockHz)
		return
	}
	t.threshold[index] = value & (thermalThreshold | thermalBelow | thermalIRQ | thermalValid)
	t.restart(index, now, clockHz)
}

func (t *thermal750) restart(index int, now int64, clockHz uint64) {
	t.threshold[index] &^= thermalSampled | thermalCrossed
	t.deadline[index] = 0
	t.pending &^= 1 << index
	if t.control&thermalEnable != 0 && t.threshold[index]&thermalValid != 0 {
		cycles := uint64((t.control & thermalInterval) >> 1)
		// The machine clock has 512 ticks per microsecond.
		delay := max(1, (cycles*512_000_000+clockHz-1)/clockHz)
		t.deadline[index] = now + int64(delay)
	}
}

func (t *thermal750) sample(index int, now int64) {
	deadline := t.deadline[index]
	if deadline == 0 || now < deadline {
		return
	}
	const junctionCelsius = 45
	correction := int(t.control>>25&7) * 2
	if t.control&(1<<28) != 0 {
		correction += 20
	}
	if t.control&(1<<29) == 0 {
		correction = -correction
	}
	temperature := junctionCelsius + correction
	bits := t.threshold[index]
	threshold := int((bits & thermalThreshold) >> 23)
	bits |= thermalSampled
	if bits&thermalBelow == 0 && temperature > threshold || bits&thermalBelow != 0 && temperature < threshold {
		bits |= thermalCrossed
		if bits&thermalIRQ != 0 {
			t.pending |= 1 << index
		}
	}
	t.threshold[index], t.deadline[index] = bits, 0
}

func (t *thermal750) interruptDeadline() int64 {
	if t.pending != 0 {
		return 0
	}
	deadline := int64(math.MaxInt64)
	for i, due := range t.deadline {
		if due != 0 && t.threshold[i]&thermalIRQ != 0 {
			deadline = min(deadline, due)
		}
	}
	return deadline
}

func (t *thermal750) takeInterrupt(now int64) bool {
	t.sample(0, now)
	t.sample(1, now)
	pending := t.pending != 0
	t.pending = 0
	return pending
}
