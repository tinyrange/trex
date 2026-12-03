package ods2

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/tinyrange/trex/archive/vmsbackup"
)

// FixedRecordFile adds a new version-one RMS file with fixed-length records during image restore.
// Parent is the saved directory file's full BACKUP name.
type FixedRecordFile struct {
	Parent, Name string
	RecordSize   uint16
	Data         []byte
}

var odsName = regexp.MustCompile(`^[A-Z0-9_$-]{1,39}\.[A-Z0-9_$-]{1,39}$`)

func insertRecord(entries []vmsbackup.Entry, file FixedRecordFile) ([]vmsbackup.Entry, error) {
	if !odsName.MatchString(file.Name) || file.RecordSize == 0 || file.RecordSize > 512 || 512%file.RecordSize != 0 || len(file.Data) == 0 || len(file.Data)%int(file.RecordSize) != 0 || len(file.Data) > 32<<20 {
		return nil, fmt.Errorf("expected an ODS-2 name and complete fixed-length records aligned to disk blocks")
	}
	var dir *vmsbackup.Entry
	var highest uint32
	for i := range entries {
		e := &entries[i]
		for _, a := range e.Attributes {
			if a.Kind == 44 && len(a.Data) == 6 {
				highest = max(highest, fileID(a.Data).Number)
			}
		}
		if string(e.Name) == file.Parent {
			dir = e
		}
	}
	if dir == nil || dir.Data == nil || dir.Size < 0 || dir.Size > 32<<20 || highest >= 65535 {
		return nil, fmt.Errorf("missing or unsupported parent directory or file ID")
	}
	a, err := attributes(dir.Attributes)
	if err != nil {
		return nil, err
	}
	if err := checkAttrs(a, map[uint16]int{44: 6, 46: 4, 51: 4, 79: 4}); err != nil {
		return nil, err
	}
	if le.Uint32(a[51])&0x2000 == 0 {
		return nil, fmt.Errorf("parent is not a directory")
	}
	raw := make([]byte, dir.Size)
	if n, err := dir.Data.ReadAt(raw, 0); n != len(raw) || err != nil && err != io.EOF {
		return nil, fmt.Errorf("cannot read parent directory")
	}
	name := []byte(file.Name)
	at := 6 + ((len(name) + 1) &^ 1)
	record := make([]byte, at+8)
	le.PutUint16(record, uint16(len(record)-2))
	le.PutUint16(record[2:], 32767)
	record[5] = byte(len(name))
	copy(record[6:], name)
	le.PutUint16(record[at:], 1)
	le.PutUint16(record[at+2:], uint16(highest+1))
	le.PutUint16(record[at+4:], 1)
	var out []byte
	pos := 0
	// The VMS 5.5 boot-time directory reader needs the end-of-block marker.
	// Keep two bytes free when repacking records from different input blocks.
	emit := func(r []byte) {
		if len(out) == 0 || pos+len(r) > 510 {
			out = append(out, make([]byte, 512)...)
			pos = 0
		}
		block := out[len(out)-512:]
		copy(block[pos:], r)
		pos += len(r)
		if pos < 512 {
			le.PutUint16(block[pos:], 65535)
		}
	}
	inserted := false
	for i := 0; i < len(raw); {
		if i+2 > len(raw) {
			return nil, fmt.Errorf("truncated directory")
		}
		n := int(le.Uint16(raw[i:]))
		if n == 65535 {
			i = (i/512 + 1) * 512
			continue
		}
		n += 2
		if n < 16 || n%2 != 0 || i+n > len(raw) || i%512+n > 512 || int(raw[i+5])+6 > n-8 {
			return nil, fmt.Errorf("invalid directory record")
		}
		cmp := bytes.Compare(raw[i+6:i+6+int(raw[i+5])], name)
		if cmp == 0 {
			return nil, fmt.Errorf("file already exists")
		}
		if cmp > 0 && !inserted {
			emit(record)
			inserted = true
		}
		emit(raw[i : i+n])
		i += n
	}
	if !inserted {
		emit(record)
	}
	blocks := uint32(len(out) / 512)
	le.PutUint32(a[46], max(le.Uint32(a[46]), blocks))
	le.PutUint32(a[79], le.Uint32(a[46])+1)
	dir.Data = bytes.NewReader(out)
	dir.Size = int64(len(out))
	child := vmsbackup.Entry{Name: []byte(strings.TrimSuffix(strings.Replace(file.Parent, "]", ".", 1), ".DIR;1") + "]" + file.Name + ";1"), Size: int64(len(file.Data)), Data: bytes.NewReader(file.Data)}
	for _, field := range dir.Attributes {
		if field.Kind == 69 {
			continue
		}
		field.Data = bytes.Clone(field.Data)
		child.Attributes = append(child.Attributes, field)
	}
	c, _ := attributes(child.Attributes)
	if err := checkAttrs(c, map[uint16]int{45: 6, 48: 2, 49: 2, 50: 1, 52: 32}); err != nil {
		return nil, err
	}
	copy(c[45], a[44])
	c[45][4] = 0
	le.PutUint16(c[44], uint16(highest+1))
	le.PutUint16(c[44][2:], 1)
	c[44][5] = 0
	allocated := uint32((len(file.Data) + 511) / 512)
	le.PutUint32(c[46], allocated)
	le.PutUint32(c[51], 0)
	le.PutUint32(c[79], allocated+1)
	le.PutUint16(c[48], 0xf880)
	le.PutUint16(c[49], 0)
	c[50][0] = 2
	clear(c[52])
	c[52][0] = 1
	le.PutUint16(c[52][2:], file.RecordSize)
	le.PutUint16(c[52][16:], file.RecordSize)
	return append(entries, child), nil
}
