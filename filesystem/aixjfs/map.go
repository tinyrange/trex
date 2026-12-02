// Package aixjfs constructs AIX JFS version 3p filesystems.
package aixjfs

import "encoding/binary"

const page = 4096

var be = binary.BigEndian

// A v4 allocation map page describes 16384 fragments or inodes. The
// working and permanent bitmaps agree on a clean filesystem. Each leaf
// summarizes the longest free run in an aligned group of 64 bits.
func allocationMap(used []bool, ag, kind int) []byte {
	n := (len(used) + 16383) / 16384
	pages := n + (n+7)/8
	// mkfs reserves one additional bitmap page for a one-page map.
	if pages < 3 {
		pages = 3
	}
	out := make([]byte, pages*page)
	totalFree, last := 0, 0
	for i, v := range used {
		if v {
			last = i
		} else {
			totalFree++
		}
	}
	for k := 0; k < n; k++ {
		summary := (k / 8) * 9 * page
		ctl := out[summary+k%8*512:][:512]
		bits := out[summary+(1+k%8)*page:][:page]
		lo := k * 16384
		end := min(lo+16384, len(used))
		groups := (end - lo + ag - 1) / ag
		be.PutUint32(ctl[12:], uint32(groups))
		be.PutUint32(ctl[36:], 1)
		if k == 0 {
			for i, v := range []int{len(used), totalFree, ag, groups, (len(used) + ag - 1) / ag, last, kind, 32, 0, 1} {
				be.PutUint32(ctl[i*4:], uint32(v))
			}
		}
		tree := ctl[160:500]
		for i := 0; i < 16384; i++ {
			if lo+i >= end || used[lo+i] {
				bits[i/8] |= 0x80 >> uint(i%8)
			} else {
				p := ctl[48+2*(i/ag):]
				be.PutUint16(p, be.Uint16(p)+1)
			}
		}
		copy(bits[2048:], bits[:2048])
		for i := 0; i < 256; i++ {
			best, run := 0, 0
			for j := i * 64; j < (i+1)*64; j++ {
				if bits[j/8]&(0x80>>uint(j%8)) == 0 {
					run++
					best = max(best, run)
				} else {
					run = 0
				}
			}
			tree[84+i] = byte(best)
		}
		for i := 83; i >= 0; i-- {
			p := tree[4+i*4:]
			tree[i] = max(p[0], p[1], p[2], p[3])
		}
	}
	return out
}
