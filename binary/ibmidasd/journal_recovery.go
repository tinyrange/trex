package ibmidasd

import (
	"encoding/binary"
	"fmt"
)

// JournalStreamHeaders sets the RS540 sector completion bits for one active
// receiver page. LIC consults the bit when a record crosses a sector boundary.
// written counts bytes on this page up to the receiver's next write position.
func JournalStreamHeaders(headers []byte, written int) ([]byte, error) {
	if len(headers) != 64 || written < 0 || written > PageBytes {
		return nil, fmt.Errorf("ibmi journal stream: expected eight sector headers and a page-relative write position")
	}
	out := append([]byte(nil), headers...)
	for sector := 0; sector < 8; sector++ {
		at := sector*8 + 7
		out[at] &^= 4
		if (sector+1)*512 <= written {
			out[at] |= 4
		}
	}
	return out, nil
}

// JournalRecoveryTable makes the RS540 ASP 1 journal recovery segment at SID
// 4a. LIC uses its 16-byte records to reopen journals and their attached
// receivers during IPL. Detached receivers stay in the journal's own roster.
func JournalRecoveryTable(pairs [][2]uint64) ([]byte, error) {
	const base = 0x4a000000
	if len(pairs) == 0 || len(pairs) > (PageBytes-0x100)/32 {
		return nil, fmt.Errorf("ibmi journal recovery: initial registry must fit one page")
	}
	data := make([]byte, PageBytes)
	be := binary.BigEndian
	be.PutUint64(data, 0x20700008039000a4)
	be.PutUint64(data[8:], base)
	be.PutUint16(data[16:], 1)
	be.PutUint32(data[24:], 8)
	be.PutUint32(data[32:], 1)
	be.PutUint32(data[44:], 0x38000)
	seen := map[uint64]bool{base: true}
	at := 0x100
	for _, pair := range pairs {
		for i, address := range pair {
			if address == 0 || address&0xffffff != 0 || seen[address] {
				return nil, fmt.Errorf("ibmi journal recovery: duplicate or invalid segment %#x", address)
			}
			seen[address] = true
			be.PutUint64(data[at:], address)
			data[at+8] = [2]byte{9, 7}[i]
			at += 16
		}
	}
	return data, nil
}
