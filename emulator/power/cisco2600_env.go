package power

import (
	"bytes"
	"strings"
)

// The monitor reads and writes strings in the caller's address space, which
// is saved in SRR1 on entry to the real-mode system-call vector.
func cisco2600MonitorString(c *CPU, address uint64) (string, bool) {
	var data []byte
	for len(data) < 1025 {
		n := min(1025-len(data), int(0x400-address&0x3ff))
		chunk, err := c.ReadEffective(address, n)
		if err != nil {
			return "", false
		}
		if end := bytes.IndexByte(chunk, 0); end >= 0 {
			return string(append(data, chunk[:end]...)), true
		}
		data = append(data, chunk...)
		address += uint64(n)
	}
	return "", false
}

func (b *cisco2600Board) environmentCall(c *CPU, set bool) uint64 {
	msr := c.MSR
	c.MSR = c.SRR1 & msr8xxMask
	defer func() { c.MSR = msr }()
	const failure = 0xffffffff
	argument, ok := cisco2600MonitorString(c, uint64(uint32(c.GPR[4])))
	if !ok {
		return failure
	}
	if set {
		name, value, found := strings.Cut(argument, "=")
		if !found || name == "" {
			return failure
		}
		if _, exists := b.environment[name]; !exists && len(b.environment) >= 64 {
			return failure
		}
		b.environment[name] = value
		return 0
	}
	value, found := b.environment[argument]
	if !found || uint32(len(value)+1) > uint32(c.GPR[6]) {
		return failure
	}
	address := uint64(uint32(c.GPR[5]))
	data := append([]byte(value), 0)
	if !cisco2600MonitorWrite(c, address, data) {
		return failure
	}
	return uint64(len(value))
}

func cisco2600MonitorWrite(c *CPU, address uint64, data []byte) bool {
	msr := c.MSR
	c.MSR = c.SRR1 & msr8xxMask
	defer func() { c.MSR = msr }()
	for i := uint64(0); i < uint64(len(data)); {
		at := address + i
		if _, err := c.Translate(at, false, accessWrite); err != nil {
			return false
		}
		i += 0x400 - at&0x3ff
	}
	return c.WriteEffective(address, data) == nil
}
