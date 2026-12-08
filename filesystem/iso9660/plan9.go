package iso9660

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf8"
)

type plan9Metadata struct {
	owner, group string
	mode         uint32
	modified     int64
}

// dump9660 stores the original filename, textual owner/group and Plan 9
// mode in the primary directory record's System Use area.
func isPlan9Descriptor(sector []byte) bool {
	identifier := strings.TrimRight(string(sector[8:40]), " ")
	application := strings.TrimRight(string(sector[574:702]), " ")
	return strings.HasPrefix(identifier, "PLAN 9 ") && application == "DUMP9660"
}

func plan9Record(record isoDirRecord, raw []byte) (isoDirRecord, error) {
	su := systemUse(raw[:int(raw[0])])
	var fields [3]string
	offset := 0
	for i := range fields {
		if offset == len(su) {
			return record, fmt.Errorf("iso: short Plan 9 System Use record for %q", record.name)
		}
		size := int(su[offset])
		offset++
		if size > len(su)-offset {
			return record, fmt.Errorf("iso: truncated Plan 9 System Use string for %q", record.name)
		}
		name := string(su[offset : offset+size])
		if !utf8.ValidString(name) || strings.ContainsAny(name, "\x00/") {
			return record, fmt.Errorf("iso: invalid Plan 9 System Use string for %q", record.name)
		}
		fields[i] = name
		offset += size
	}
	offset = (offset + 1) &^ 1
	if offset+4 > len(su) {
		return record, fmt.Errorf("iso: missing Plan 9 mode for %q", record.name)
	}
	mode := binary.LittleEndian.Uint32(su[offset:])
	if (mode>>31 != 0) != record.isDir() {
		return record, fmt.Errorf("iso: conflicting Plan 9 directory flag for %q", record.name)
	}
	switch fields[0] {
	case ".", "..":
		return record, fmt.Errorf("iso: invalid Plan 9 alternate filename %q", fields[0])
	case "":
		record.name = strings.ToLower(record.name)
	default:
		record.name = "/" + fields[0]
	}
	var stamp int64
	if mtime, err := isoTimestamp(raw[18:25]); err == nil {
		stamp = mtime.Unix()
	}
	record.p9 = &plan9Metadata{owner: fields[1], group: fields[2], mode: mode, modified: stamp}
	return record, nil
}
