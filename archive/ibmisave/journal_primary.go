package ibmisave

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// initialJournalPrimaries builds the 0901 and active 0701 immediately after
// the saved receiver joins the journal. LIC allocates the journal's working
// buffers on IPL. Their previous addresses have no place on a new disk.
func (o Object) initialJournalPrimaries(rosterFile, receiverSpace star.File, history []uint64, library, owner, receiverOwner uint64, public uint16, attached, opened, first, updated uint64, attachments int) ([]databaseSegment, error) {
	if rosterFile == nil || receiverSpace == nil || rosterFile.Size() != 2*pageSize || receiverSpace.Size() != 5*pageSize || len(history) != 3 ||
		o.Type != 0x701 || len(o.Sections) != 9 || o.Sections[0].Data == nil || o.Sections[0].Data.Size() != 3*pageSize || len(o.RawName) != 30 {
		return nil, fmt.Errorf("ibmi save: invalid initial journal controls")
	}
	be := binary.BigEndian
	roster, err := star.ReadAll(rosterFile)
	if err != nil {
		return nil, err
	}
	aux, err := star.ReadAll(receiverSpace)
	if err != nil {
		return nil, err
	}
	body := aux[4*pageSize:]
	journal, active := be.Uint64(roster[8:]), be.Uint64(aux[8:])
	jspace, rspace := be.Uint64(roster[24:])-pageSize, be.Uint64(aux[24:])-4*pageSize
	entries := roster[pageSize+0x1e0:]
	detached := be.Uint64(entries[72:]) - 0x700
	used := map[uint64]bool{}
	for _, a := range []uint64{journal, active, jspace, rspace, detached, library, history[0], history[1], history[2]} {
		if a == 0 || a&segmentOffsetMask != 0 || used[a] {
			return nil, fmt.Errorf("ibmi save: inconsistent journal component placement")
		}
		used[a] = true
	}
	for _, a := range []uint64{owner, receiverOwner} {
		if a == 0 || a&segmentOffsetMask != 0 || used[a] {
			return nil, fmt.Errorf("ibmi save: invalid journal owner")
		}
	}
	jcreated, rcreated := be.Uint64(body[0xa6:]), be.Uint64(body[0xae:])
	if be.Uint64(roster) != 0x0002001003800090 || be.Uint64(aux) != 0x00020028038000b0 || be.Uint64(body[24:]) != journal+0x900 ||
		int(be.Uint32(body[0xe0:])) != 2+attachments || be.Uint64(entries[200:]) != active+0x700 || jcreated > rcreated || rcreated > attached || attached > opened || opened > first || first > updated {
		return nil, fmt.Errorf("ibmi save: expected a newly attached receiver with four restore entries")
	}
	j := make([]byte, pageSize)
	r := make([]byte, 3*pageSize)
	if _, err := star.ReadFullAt(o.Sections[0].Data, r[:0x110], 0); err != nil {
		return nil, err
	}
	fillHeader := func(h []byte, address, space, profile, created uint64, typ uint16, name []byte) {
		be.PutUint64(h[8:], address)
		be.PutUint16(h[16:], 1)
		be.PutUint64(h[24:], space)
		be.PutUint16(h[34:], typ)
		for i := 36; i < 66; i++ {
			h[i] = 0x40
		}
		copy(h[36:66], name)
		be.PutUint64(h[0x50:], created)
		be.PutUint64(h[0x58:], profile)
		be.PutUint64(h[0x68:], library)
		be.PutUint64(h[0x70:], address+0x100)
		be.PutUint64(h[0x78:], 0x0002000001000000)
		be.PutUint64(h[0x80:], updated)
		be.PutUint64(h[0xa0:], 0x0000ff1c00000001)
		be.PutUint16(h[0xf0:], 1)
	}
	fillHeader(j, journal, jspace+pageSize, owner, jcreated, 0x901, body[0x28:0x32])
	be.PutUint64(j, 0x000100080b9000b4)
	be.PutUint16(j[32:], 0x8100)
	be.PutUint16(j[66:], 0x8000)
	be.PutUint32(j[68:], pageSize)
	be.PutUint32(j[72:], 24)
	be.PutUint16(j[76:], public)
	be.PutUint16(j[78:], 0x1300)
	be.PutUint16(j[0xc8:], 0xe001)
	be.PutUint64(j[0x100:], 0x0006001a000a000a)
	be.PutUint64(j[0x108:], 0x0001000000004100)
	be.PutUint64(j[0x110:], active)
	be.PutUint64(j[0x180:], 4)
	be.PutUint64(j[0x188:], 0xc0000000)
	be.PutUint64(j[0x220:], 0x0000000200000034)
	be.PutUint64(j[0x250:], 0x540000)
	be.PutUint64(j[0x270:], journal+0x380)
	be.PutUint64(j[0x280:], 5)
	be.PutUint64(j[0x298:], 4)
	be.PutUint64(j[0x2a0:], 4)
	be.PutUint64(j[0x2f8:], 1)
	for i, a := range []uint64{active, detached} {
		off := 0x340 + 64*i
		be.PutUint64(j[off:], a)
		copy(j[off+32:off+42], body[0x1e0+64*i:0x1ea+64*i])
		be.PutUint32(j[off+56:], 0xa0830700)
	}

	fillHeader(r, active, rspace+4*pageSize, receiverOwner, rcreated, 0x701, body[0x1ea:0x1f4])
	be.PutUint32(r[0x48:], 19*8) // 3+1+2+8+5 logical pages
	be.PutUint64(r[0x88:], journal+0x340)
	copy(r[0x98:0xa0], body[0x1e0:0x1e8])
	dir, stream, timeIndex := history[0], history[1], history[2]
	be.PutUint64(r[0x110:], active+0x2490)
	be.PutUint64(r[0x118:], active+0x24b0)
	be.PutUint64(r[0x120:], active+0x400)
	be.PutUint64(r[0x128:], dir+0x100)
	be.PutUint64(r[0x130:], active+0x2460)
	be.PutUint64(r[0x140:], journal)
	be.PutUint64(r[0x150:], 0x640001)
	be.PutUint64(r[0x158:], 0x340001)
	be.PutUint64(r[0x168:], 0xf780000000000000)
	be.PutUint64(r[0x180:], 0x04d8c78100ffffff)
	be.PutUint64(r[0x190:], 0x8000000000000000)
	be.PutUint64(r[0x1b0:], 0x200000010000)
	be.PutUint64(r[0x1b8:], 0x38)
	be.PutUint64(r[0x1c0:], timeIndex+0x38)
	be.PutUint64(r[0x1c8:], timeIndex+8*pageSize-1)
	be.PutUint64(r[0x1d8:], 0x100000001)
	be.PutUint64(r[0x1e0:], 1<<32)
	be.PutUint64(r[0x200:], updated)
	be.PutUint64(r[0x208:], opened)
	be.PutUint64(r[0x210:], updated)
	be.PutUint64(r[0x220:], timeIndex+0x38)
	be.PutUint64(r[0x228:], 0x1d100010000)
	be.PutUint64(r[0x230:], 0x1000001800000)
	be.PutUint64(r[0x248:], 4)
	be.PutUint64(r[0x250:], 1)
	be.PutUint64(r[0x258:], 4)
	be.PutUint64(r[0x260:], attached)
	copy(r[0x270:0x278], j[0x100:0x108])
	be.PutUint64(r[0x278:], 0x1db00000000)
	be.PutUint64(r[0x288:], 1<<32)
	be.PutUint64(r[0x300:], 0x400000001)
	be.PutUint64(r[0x308:], first)
	be.PutUint64(r[0x310:], 0x2ba)
	be.PutUint64(r[0x318:], 4)
	be.PutUint64(r[0x320:], 4)
	for _, off := range []int{0x400, 0x408, 0x410} {
		be.PutUint64(r[off:], stream+0x3e4)
	}
	be.PutUint64(r[0x418:], stream+pageSize-1)
	be.PutUint64(r[0x420:], 0x1000000002000)
	be.PutUint64(r[0x428:], 0x1000100000000)
	be.PutUint64(r[0x448:], 4)
	be.PutUint64(r[0x458:], 0x3a4)
	be.PutUint64(r[0x468:], 4<<32)
	be.PutUint64(r[0x470:], 0xff000000000000)
	be.PutUint64(r[0x2478:], 1<<16)
	be.PutUint64(r[0x2488:], 1<<16)
	be.PutUint64(r[0x24b0:], 1)
	be.PutUint64(r[0x24c0:], timeIndex)
	be.PutUint64(r[0x24c8:], 1)
	be.PutUint64(r[0x24d0:], first&0xffffffff00000000|0x20)
	be.PutUint64(r[0x24d8:], 0x38<<32)
	return []databaseSegment{{address: journal, data: j}, {address: active, data: r}}, nil
}
