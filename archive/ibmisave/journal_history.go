package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// receiverRestoreJob supplies the context recorded by the V5R4 OS restore
// job when it creates a journal and restores the detached 0701 object.
type receiverRestoreJob struct {
	Number                int
	SaveFile, SaveLibrary string
	RestoreStarted        uint64
	EntryTimes            [4]uint64
}

// startReceiverHistory emits the first stream, stream directory and time
// index of a new receiver when restoring its saved receiver is the first
// object operation. File journaling and database writes follow this prefix.
func (o Object) startReceiverHistory(p activeReceiverPlacement, directory, stream, timeIndex uint64, job receiverRestoreJob) ([]databaseSegment, error) {
	used := map[uint64]bool{}
	for _, a := range []uint64{p.Journal, p.Receiver, directory, stream, timeIndex} {
		if a == 0 || a&segmentOffsetMask != 0 || used[a] {
			return nil, fmt.Errorf("ibmi save: invalid active receiver history placement")
		}
		used[a] = true
	}
	if job.Number < 0 || job.Number > 999999 || p.Identity == 0 || p.JournalCreated > p.ReceiverCreated || p.ReceiverCreated > job.EntryTimes[0] || job.RestoreStarted > job.EntryTimes[3] {
		return nil, fmt.Errorf("ibmi save: invalid journal restore job or times")
	}
	for i, t := range job.EntryTimes {
		if t == 0 || (i > 0 && t < job.EntryTimes[i-1]) {
			return nil, fmt.Errorf("ibmi save: invalid journal entry time %d", i+1)
		}
	}
	aux, err := o.receiverSubjectSpace()
	if err != nil {
		return nil, err
	}
	subjects, err := receiverSubjectDirectory(aux, o.RawName)
	if err != nil {
		return nil, err
	}
	saved := subjects[0x100:0x140]
	if textIdentifier(saved[40:47]) != "JRNRCV" || o.Sections[2].Data == nil || o.Sections[2].Data.Size() != pageSize {
		return nil, fmt.Errorf("ibmi save: invalid first receiver subject or record stream")
	}
	raw, err := documentName(activeReceiverName(o.Name), 10)
	if err != nil {
		return nil, err
	}
	system, err := documentName(p.System, 8)
	if err != nil {
		return nil, err
	}
	file, err := documentName(job.SaveFile, 10)
	if err != nil {
		return nil, err
	}
	library, err := documentName(job.SaveLibrary, 10)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	makeSegment := func(address uint64, pages int, header uint64) databaseSegment {
		data := make([]byte, pages*pageSize)
		be.PutUint64(data, header)
		be.PutUint64(data[8:], p.Receiver)
		be.PutUint16(data[16:], 1)
		return databaseSegment{address: address, data: data}
	}
	dir := makeSegment(directory, 1, 0x00260008039400a4)
	be.PutUint64(dir.data[0x100:], stream)
	records := makeSegment(stream, 2, 0x000c001003b400a4)
	records.data[0x12] = 0x1f
	be.PutUint16(records.data[0x20:], 1)
	be.PutUint16(records.data[0x2c:], 1)
	time := makeSegment(timeIndex, 8, 0x002700400bb400a4)
	be.PutUint64(time.data[0x20:], 1)
	be.PutUint64(time.data[0x28:], job.EntryTimes[0]&0xffffffff00000000)
	be.PutUint64(time.data[0x30:], 0x0001000000000040)
	jobName, _ := documentName("QBCHINST", 10)
	user, _ := documentName("QLPINSTALL", 10)
	number, _ := documentName(fmt.Sprintf("%06d", job.Number), 6)
	program, _ := documentName("QCMD", 10)
	at, previous := 0x40, 0
	for i, n := range []int{467, 168, 165, 132} {
		r := records.data[at : at+n]
		if i == 0 {
			// The media creation record supplies receiver attributes, text,
			// owner and authority exactly as chosen for this journal.
			if _, err := star.ReadFullAt(o.Sections[2].Data, r, 0x40); err != nil {
				return nil, err
			}
			if be.Uint32(r) != 0 || be.Uint32(r[4:]) != 467 || be.Uint64(r[8:]) != 1 || be.Uint32(r[16:]) != 0x09012005 ||
				!bytes.Equal(r[0x55:0x5f], saved[10:20]) || !bytes.Equal(r[0x125:0x12f], saved[:10]) {
				return nil, fmt.Errorf("ibmi save: invalid receiver creation entry")
			}
			copy(r[0x55:], raw)
			r[0x73] |= 0x80
			be.PutUint64(r[0x79:], p.ReceiverCreated)
			be.PutUint32(r[0x81:], 2)
			be.PutUint32(r[0x89:], p.Identity)
			be.PutUint64(r[0xb9:], p.JournalCreated)
			copy(r[0xc1:], system)
			be.PutUint64(r[0x125:], 0x0020000000000000|p.Journal>>24)
		} else {
			be.PutUint32(r, uint32(previous))
			be.PutUint32(r[4:], uint32(n))
			be.PutUint64(r[8:], uint64(i+1))
			be.PutUint32(r[16:], []uint32{0x00b90085, 0x07001085, 0x07004085}[i-1])
			be.PutUint16(r[20:], 10)
			r[26] = 0x5d
			copy(r[79:89], saved[:10])
			be.PutUint32(r[89:], 0x3f)
			payload := r[0x5d:]
			switch i {
			case 1: // register the detached receiver in the subject directory
				be.PutUint32(payload, 0x140)
				copy(payload[4:52], saved[:48])
				be.PutUint64(payload[52:], ^uint64(0))
				payload[70] = 0xf1
			case 2: // restore the 0701 object
				be.PutUint16(payload, 0x0701)
				copy(payload[2:32], o.RawName)
				payload[64] = 0x28
			case 3: // identify the restore source
				be.PutUint64(payload, job.RestoreStarted)
				copy(payload[8:], []byte{0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0xe2, 0xc1, 0xe5, 0xc6, 0xf1}) // "      SAVF1"
				copy(payload[19:], file)
				copy(payload[29:], library)
			}
		}
		var tod [8]byte
		be.PutUint64(tod[:], job.EntryTimes[i])
		copy(r[27:33], tod[:6])
		copy(r[33:43], jobName)
		copy(r[43:53], user)
		copy(r[53:59], number)
		copy(r[59:69], user)
		copy(r[69:79], program)
		previous, at = n, at+n
	}
	be.PutUint32(records.data[at:], uint32(previous))
	return []databaseSegment{dir, records, time}, nil
}
