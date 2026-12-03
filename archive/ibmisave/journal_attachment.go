package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// appendJournalAttachments emits the registrations in receiver-directory
// order. A static install can register the files consecutively: it has no
// intervening row changes from a running installer job.
func appendJournalAttachments(j, r, subjects, firstStream []byte, objects []uint64) ([]byte, error) {
	be := binary.BigEndian
	n := len(objects)
	if len(j) != pageSize || len(r) != 3*pageSize || len(subjects) != 5*pageSize || len(firstStream) != 2*pageSize || n < 1 || n > 49 ||
		int(be.Uint32(subjects[0x40e0:])) != n+2 || be.Uint32(firstStream[0x3e4:]) != 132 {
		return nil, fmt.Errorf("ibmi save: journal attachment directory and stream disagree")
	}
	const size = 240
	end := 0x3e4 + n*size
	pages := (end + 4 + 2*pageSize - 1) / (2 * pageSize) * 2
	stream := make([]byte, pages*pageSize)
	copy(stream, firstStream)
	be.PutUint16(stream[2:], uint16(pages*8))
	seen := map[uint64]bool{}
	for i, addr := range objects {
		if addr == 0 || addr&segmentOffsetMask != 0 || seen[addr] {
			return nil, fmt.Errorf("ibmi save: invalid attached segment")
		}
		seen[addr] = true
		sub := subjects[0x4260+64*i:][:64]
		seq := uint64(5 + i)
		if be.Uint64(sub[48:]) != seq || be.Uint64(sub[56:]) != seq || int(be.Uint16(sub[8:])) != i+1 {
			return nil, fmt.Errorf("ibmi save: invalid registration sequence at %d", i)
		}
		slot := j[0x3c0+64*i:][:64]
		be.PutUint64(slot, addr)
		copy(slot[32:42], sub[:10])
		rec := stream[0x3e4+size*i:][:size]
		copy(rec[:93], firstStream[0x360:0x360+93]) // restore-job identity and entry header
		prev := size
		if i == 0 {
			prev = 132
		}
		be.PutUint32(rec, uint32(prev))
		be.PutUint32(rec[4:], size)
		be.PutUint64(rec[8:], seq)
		copy(rec[79:89], sub[:10])
		payload := rec[93:]
		copy(payload[2:32], bytes.Repeat([]byte{0x40}, 30))
		copy(payload[2:12], sub[10:20])
		switch textIdentifier(sub[40:47]) {
		case "FILE":
			be.PutUint32(slot[56:], 0xa0831900)
			be.PutUint32(rec[16:], 0x19001085)
			be.PutUint16(payload, 0x1901)
			be.PutUint16(payload[32:], 0x0401)
			copy(payload[34:64], bytes.Repeat([]byte{0x40}, 30))
			copy(payload[34:44], sub[20:30])
		case "QDDS":
			be.PutUint32(slot[56:], 0xa0010b00)
			be.PutUint32(rec[16:], 0x0b001085)
			be.PutUint16(payload, 0x0b90)
			copy(payload[12:22], sub[30:40])
		default:
			return nil, fmt.Errorf("ibmi save: unsupported journal subject")
		}
		payload[64] = 0x28
		be.PutUint32(payload[72:], uint32(0x180+i*64))
		copy(payload[76:124], sub[:48])
		be.PutUint64(payload[124:], ^uint64(0))
		payload[142] = 0xf1
	}
	be.PutUint32(stream[end:], size)
	last := uint64(n + 4)
	be.PutUint32(j[0x220:], uint32(n+2))
	be.PutUint64(j[0x270:], be.Uint64(j[8:])+0x380+uint64(n)*64)
	for _, off := range []int{0x180, 0x298, 0x2a0} {
		be.PutUint64(j[off:], last)
	}
	be.PutUint64(j[0x280:], last+1)
	for _, off := range []int{0x248, 0x258, 0x318, 0x320, 0x448} {
		be.PutUint64(r[off:], last)
	}
	base := be.Uint64(r[0x400:]) &^ segmentOffsetMask
	for _, off := range []int{0x400, 0x408, 0x410} {
		be.PutUint64(r[off:], base+uint64(end))
	}
	be.PutUint64(r[0x418:], base+uint64((end/pageSize+1)*pageSize-1))
	be.PutUint64(r[0x420:], 1<<48|uint64(len(stream)))
	be.PutUint64(r[0x458:], uint64(end-0x40))
	be.PutUint64(r[0x468:], last<<32)
	be.PutUint32(r[0x48:], uint32((17+pages)*8))
	return stream, nil
}
