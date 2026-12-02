package ods2

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/archive/vmsbackup"
	starfile "github.com/tinyrange/trex/storage/star"
)

func savedFile(id uint16, name string, data []byte) vmsbackup.Entry {
	a := savedAttributes{}
	for k, n := range map[uint16]int{43: 2, 44: 6, 45: 6, 46: 4, 47: 4, 48: 2, 49: 2, 50: 1, 51: 4, 52: 32, 53: 2, 54: 8, 55: 8, 56: 8, 57: 8, 79: 4} {
		a[k] = make([]byte, n)
	}
	le.PutUint16(a[43], 0x0201)
	le.PutUint16(a[44], id)
	le.PutUint16(a[44][2:], min(id, 3))
	a[44][4] = 1
	le.PutUint32(a[46], uint32((len(data)+511)/512))
	e := vmsbackup.Entry{Name: []byte("[000000]" + name + ";1"), Data: bytes.NewReader(data), Size: int64(len(data))}
	for k, v := range a {
		e.Attributes = append(e.Attributes, vmsbackup.Attribute{Kind: k, Data: v})
	}
	return e
}

func TestRestoreFileIDsAndAllocation(t *testing.T) {
	vol := savedAttributes{20: {1, 2}, 21: []byte("SMOKETEST   "), 23: []byte("DECFILE11B  "), 30: make([]byte, 8), 31: {1}, 32: {1}, 68: make([]byte, 496)}
	entries := []vmsbackup.Entry{savedFile(1, "INDEXF.SYS", nil), savedFile(2, "BITMAP.SYS", nil), savedFile(3, "BADBLK.SYS", nil), savedFile(4, "000000.DIR", nil), savedFile(77, "VMB.EXE", bytes.Repeat([]byte{0xa3}, 600))}
	entries[4].Attributes = append(entries[4].Attributes, vmsbackup.Attribute{Kind: 69, Data: []byte{1, 0, 0, 0}})
	disk, err := buildImage(vol, entries, 22, 19, 32, 22*19*32)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Open(&starfile.Bytes{Data: disk})
	if err != nil {
		t.Fatal(err)
	}
	h, f, err := v.File(FileID{Number: 77, Sequence: 3})
	if err != nil || f.Size() != 600 || h.AllocatedBlocks != 2 || len(h.Extents) != 1 {
		t.Fatal(h, err)
	}
	lbn := invertedLong(disk[4:8])
	if lbn != h.Extents[0].LBN || disk[lbn*512+599] != 0xa3 {
		t.Fatal("boot pointer or payload")
	}
	idx := disk[v.Home.BitmapLBN*512:]
	if idx[76/8]&(1<<(76%8)) == 0 || idx[75/8]&(1<<(75%8)) != 0 {
		t.Fatal("FID allocation")
	}
	_, bitmap, err := v.File(FileID{Number: 2, Sequence: 2})
	if err != nil {
		t.Fatal(err)
	}
	bits := make([]byte, bitmap.Size()-512)
	if _, err := bitmap.ReadAt(bits, 512); err != nil {
		t.Fatal(err)
	}
	free := func(l uint32) bool { return bits[l/8]&(1<<(l%8)) != 0 }
	if free(0) || free(1) || !free(2) || free(v.Home.AlternateIndex) || free(lbn) || free(lbn+1) || !free(lbn+2) {
		t.Fatal("bad free-space bitmap")
	}
	entries[4].MissingContents = true
	if _, err := buildImage(vol, entries, 22, 19, 32, 22*19*32); err == nil {
		t.Fatal("missing boot data accepted")
	}
}

func TestInsertFixedRecordInSortedDirectory(t *testing.T) {
	raw := make([]byte, 512)
	copy(raw, []byte{16, 0, 0xff, 0x7f, 0, 3, 'Z', '.', 'Z', 0, 1, 0, 31, 0, 1, 0, 0, 0, 0xff, 0xff})
	parent := savedFile(21, "SYSEXE.DIR", raw)
	attrs, _ := attributes(parent.Attributes)
	le.PutUint32(attrs[51], 0x2000)
	file := FixedRecordFile{Parent: string(parent.Name), Name: "A.DAT", RecordSize: 512, Data: make([]byte, 512)}
	entries, err := insertRecord([]vmsbackup.Entry{parent}, file)
	if err != nil {
		t.Fatal(err)
	}
	dir := make([]byte, entries[0].Size)
	_, _ = entries[0].Data.ReadAt(dir, 0)
	rows, err := ReadDirectory(&starfile.Bytes{Data: dir}, 10)
	if err != nil || len(rows) != 2 || string(rows[0].Name) != "A.DAT" || rows[0].ID.Number != 22 || rows[1].ID.Number != 31 {
		t.Fatalf("directory %+v, %v", rows, err)
	}
	if _, err := insertRecord(entries, file); err == nil {
		t.Fatal("duplicate file accepted")
	}
}

// VMS 5.5 SYSINIT stops finding files if repacking removes the directory
// sentinel between two records that happen to add up to exactly one block.
func TestInsertKeepsDirectoryBlockTerminator(t *testing.T) {
	source := make([]byte, 1024)
	putVersions := func(b []byte, name string, count int) {
		pos := 6 + len(name)
		b[5] = byte(len(name))
		copy(b[6:], name)
		for version := count; version > 0; version-- {
			le.PutUint16(b[pos:], uint16(version))
			le.PutUint16(b[pos+2:], uint16(100+version))
			le.PutUint16(b[pos+4:], 1)
			pos += 8
		}
		le.PutUint16(b, uint16(pos-2))
		le.PutUint16(b[pos:], 65535)
	}
	putVersions(source[:512], "FIRST.V1", 30)
	putVersions(source[512:], "NEXT", 31)
	parent := savedFile(21, "SYSEXE.DIR", source)
	attrs, _ := attributes(parent.Attributes)
	le.PutUint32(attrs[51], 0x2000)
	file := FixedRecordFile{Parent: string(parent.Name), Name: "ZZ.COM", RecordSize: 64, Data: make([]byte, 192)}
	entries, err := insertRecord([]vmsbackup.Entry{parent}, file)
	if err != nil {
		t.Fatal(err)
	}
	output := make([]byte, entries[0].Size)
	if _, err := entries[0].Data.ReadAt(output, 0); err != nil {
		t.Fatal(err)
	}
	if le.Uint16(output[254:]) != 65535 || !bytes.Equal(output[518:522], []byte("NEXT")) {
		t.Fatal("directory block lost its terminator")
	}
	child, _ := attributes(entries[1].Attributes)
	if entries[1].Size != 192 || le.Uint16(child[52][2:]) != 64 || le.Uint16(child[52][16:]) != 64 {
		t.Fatal("fixed record size or file size changed")
	}
}
