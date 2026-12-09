package power

import "math/bits"

const (
	burgundyBusy   = 1 << 24
	burgundyExtend = 1 << 23
	burgundyValid  = 1 << 22
)

// burgundy models the sound controller's codec register link. The codec
// transfers one byte per command and responds in the status register.
type burgundy struct {
	control, command, status, byteswap uint32
	busyUntil, replyUntil              uint64
	frameEpoch                         uint64
	frameBase                          uint32
	samples                            uint64
	registers                          [256][4]byte
}

func (b *burgundy) rate() uint64 {
	return [...]uint64{44100, 29400, 22050, 17640, 14700, 11025, 8820, 7350}[b.control>>8&7]
}

func (b *burgundy) duration(size uint64) uint64 {
	rate := b.rate()
	return (size*1000000 + 4*rate - 1) / (4 * rate)
}

func (b *burgundy) frameCount(now uint64) uint32 {
	elapsed := now - b.frameEpoch
	rate := b.rate()
	return b.frameBase + uint32(elapsed/1000000*rate+elapsed%1000000*rate/1000000)
}

func (b *burgundy) consume(pcm []byte) {
	// The stereo DAC consumes one pair of 16-bit samples per frame even
	// when the emulated machine has no connected audio output.
	b.samples += uint64(len(pcm)) / 4
}

func (b *burgundy) access(now, offset uint64, write bool, value uint64) (uint64, bool) {
	v := bits.ReverseBytes32(uint32(value))
	switch offset {
	case 0:
		if write {
			if (v^b.control)&0x700 != 0 {
				b.frameBase, b.frameEpoch = b.frameCount(now), now
			}
			b.control = v & 0x1e7ff
		}
		v = b.control
	case 0x10:
		if write && now >= b.busyUntil {
			b.command = v & 0xffffff
			b.busyUntil = now + 1
			bytes := &b.registers[byte(v>>12)]
			lane := v >> 8 & 3
			if v&0x200000 != 0 {
				bytes[lane] = byte(v)
			} else if v&0x100000 != 0 {
				b.status = uint32(bytes[lane])<<4 | burgundyValid
				b.replyUntil = now + 4
			}
		}
		v = b.command
		if now < b.busyUntil {
			v |= burgundyBusy
		}
	case 0x20:
		v = b.status
		if now < b.replyUntil {
			v |= burgundyExtend
		}
	case 0x30:
		v = 0 // Neither ADC input is clipping.
	case 0x40:
		if write {
			b.byteswap = v & 1
		}
		v = b.byteswap
	case 0x50:
		// The sample clock advances even when the DAC is sending silence.
		if write {
			b.frameBase, b.frameEpoch = v, now
		}
		v = b.frameCount(now)
	default:
		return 0, false
	}
	return uint64(bits.ReverseBytes32(v)), true
}
