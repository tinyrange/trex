package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/tinyrange/trex/storage"
)

// A new journal on RS540 gets a receiver in the 1000 name series. The
// first six characters identify the family. Up to three trailing digits
// of the saved receiver distinguish members within that series.
func activeReceiverName(saved string) string {
	prefix := saved[:min(6, len(saved))]
	suffix := 0
	for i, place := len(saved)-1, 1; i >= 0 && place <= 100 && saved[i] >= '0' && saved[i] <= '9'; i, place = i-1, place*10 {
		suffix += int(saved[i]-'0') * place
	}
	return fmt.Sprintf("%s%04d", prefix, 1000+suffix)
}

type activeReceiverPlacement struct {
	Receiver, Space, Journal, Index, IndexSpace, Library, IndexOwner uint64
	JournalCreated, ReceiverCreated, IndexCreated, IndexUpdated      uint64
	Identity                                                         uint32
	System                                                           string
}

type receiverAttachment struct {
	File     string
	Sequence uint64 // first journal entry for the file; its members follow
}

type activeReceiverSubjects struct {
	Name              string
	Space             databaseSegment
	Index, IndexSpace storage.Reader
}

// startReceiverSubjects creates the active receiver directory after the
// saved receiver is restored. File attachments carry their actual entry
// sequence; intervening journal records need not register a new subject.
func (o Object) startReceiverSubjects(p activeReceiverPlacement, files []receiverAttachment) (*activeReceiverSubjects, error) {
	used := map[uint64]bool{}
	for _, address := range []uint64{p.Receiver, p.Space, p.Journal, p.Index, p.IndexSpace, p.Library, p.IndexOwner} {
		if address == 0 || address&segmentOffsetMask != 0 || used[address] {
			return nil, fmt.Errorf("ibmi save: invalid active journal receiver placement")
		}
		used[address] = true
	}
	if p.Identity == 0 || p.ReceiverCreated < p.JournalCreated || p.IndexUpdated < p.IndexCreated {
		return nil, fmt.Errorf("ibmi save: invalid active receiver identity or times")
	}
	data, err := o.receiverSubjectSpace()
	if err != nil {
		return nil, err
	}
	dir, err := receiverSubjectDirectory(data, o.RawName)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	body := data[4*pageSize:]
	if be.Uint32(body[0x20:]) != 0xe0 || textIdentifier(dir[0x128:0x12f]) != "JRNRCV" {
		return nil, fmt.Errorf("ibmi save: unsupported saved receiver subject directory")
	}
	active := activeReceiverName(o.Name)
	raw, err := documentName(active, 10)
	if err != nil {
		return nil, err
	}
	system, err := documentName(p.System, 8)
	if err != nil {
		return nil, err
	}
	// Keep a copy of the distribution directory before reusing its page.
	saved := bytes.Clone(dir[0x100:])
	byFile := map[string][][]byte{}
	for pos := 64; pos < len(saved); pos += 64 {
		row := saved[pos : pos+64]
		if !bytes.Equal(row[20:30], saved[20:30]) {
			continue
		}
		file := textIdentifier(row[10:20])
		byFile[file] = append(byFile[file], row)
	}
	files = append([]receiverAttachment(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Sequence < files[j].Sequence })
	clear(body[0x1e0:])
	rows := body[0x1e0:]
	copy(rows[:64], saved[:64])
	journalID := uint64(0x0020000000000000) | p.Journal>>24
	be.PutUint64(rows, journalID)
	be.PutUint16(rows[8:], 0)
	copy(rows[10:20], raw)
	clear(rows[48:64])
	copy(rows[64:128], saved[:64])
	be.PutUint64(rows[64+48:], 2)
	be.PutUint64(rows[64+56:], 2)
	count, seq := 2, uint64(4)
	for _, f := range files {
		group := byFile[f.File]
		if len(group) == 0 || f.Sequence <= seq || f.Sequence > ^uint64(0)-uint64(len(group)-1) || count+len(group) > len(rows)/64 {
			return nil, fmt.Errorf("ibmi save: invalid or unavailable journal attachment %s at %d", f.File, f.Sequence)
		}
		delete(byFile, f.File)
		seq = f.Sequence
		for i, s := range group {
			class := textIdentifier(s[40:47])
			if (i == 0 && class != "FILE") || (i > 0 && class != "QDDS") {
				return nil, fmt.Errorf("ibmi save: unexpected subject class for %s", f.File)
			}
			row := rows[count*64:][:64]
			copy(row, s)
			be.PutUint64(row, journalID)
			be.PutUint16(row[8:], uint16(count-1))
			be.PutUint64(row[48:], f.Sequence+uint64(i))
			be.PutUint64(row[56:], f.Sequence+uint64(i))
			count++
		}
		seq += uint64(len(group) - 1)
	}
	be.PutUint64(data[8:], p.Receiver)
	be.PutUint64(data[24:], p.Space+4*pageSize)
	be.PutUint32(body, 0x80000004)
	be.PutUint32(body[4:], 2)
	be.PutUint32(body[12:], p.Identity)
	be.PutUint64(body[24:], p.Journal+0x900)
	be.PutUint64(body[0xa6:], p.JournalCreated)
	be.PutUint64(body[0xae:], p.ReceiverCreated)
	copy(body[0xc2:0xca], system)
	be.PutUint32(dir, uint32(count))
	be.PutUint32(dir[4:], uint32(count))
	be.PutUint32(dir[12:], uint32(0x100+(count-1)*64))
	be.PutUint32(dir[0x14:], 0x140)
	clear(body[0x188:0x190])
	be.PutUint64(body[0x1a0:], p.JournalCreated)
	clear(body[0x1ac:0x1c0])
	if count > 2 {
		copy(body[0x1ac:0x1b6], rows[(count-1)*64:][:10])
		copy(body[0x1b6:0x1c0], rows[128:138])
	}
	be.PutUint64(body[0x1d8:], p.Index+0xe00)
	idx, aux, err := receiverSubjectIndex(data, raw, p.Index, p.IndexSpace, p.Library, p.IndexOwner, p.IndexCreated, p.IndexUpdated, true)
	if err != nil {
		return nil, err
	}
	return &activeReceiverSubjects{Name: active, Space: databaseSegment{address: p.Space, data: data, tags: []int{0x3010, 0x31d0}}, Index: idx, IndexSpace: aux}, nil
}
