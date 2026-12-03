package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"golang.org/x/text/encoding/charmap"
)

// SQLTriggerCatalog projects RS540 external row trigger definitions into the
// stored columns of QADBXTRIGB. Table names refer to the installed file.
// Definitions are returned in the order in which they occur in QDBFTDS.
// DBXTBORD retains the trigger ordinal independently of that order.
func SQLTriggerCatalog(space []byte, library, table, sqlName string) ([]map[string][]byte, error) {
	const page = 4096
	be := binary.BigEndian
	if !ValidSQLSystemName(library) || !ValidSQLSystemName(table) {
		return nil, fmt.Errorf("ibmi SQL trigger: invalid system name")
	}
	if sqlName == "" {
		sqlName = table
	}
	name, err := charmap.CodePage037.NewEncoder().Bytes([]byte(sqlName))
	if err != nil || len(name) > 128 {
		return nil, fmt.Errorf("ibmi SQL trigger: invalid SQL table name")
	}
	if len(space) < page+0x4c || be.Uint16(space[34:]) != 0x1960 || !bytes.Equal(bytes.TrimRight(space[36:66], "\x40"), cp037("QDBFTDS")) {
		return nil, fmt.Errorf("ibmi SQL trigger: expected QDBFTDS space")
	}
	body := space[page:]
	used := int64(be.Uint32(body[0x38:]))
	start := int64(be.Uint32(body[0x48:]))
	count := int64(be.Uint32(body[0x3c:]))
	if used > int64(len(body)) || start < 0x4c || start > used || count > (used-start)/0x134 {
		return nil, fmt.Errorf("ibmi SQL trigger: invalid definition directory")
	}
	rows := make([]map[string][]byte, 0, count)
	seen := make(map[uint32]bool)
	for i := int64(0); i < count; i++ {
		entry := body[start:used]
		if len(entry) < 0x134 {
			return nil, fmt.Errorf("ibmi SQL trigger: truncated entry %d", i)
		}
		length := int64(be.Uint32(entry[20:]))
		if length < 0x134 || length > int64(len(entry)) || !bytes.HasPrefix(entry, cp037("**TRG-DEF-HEAD**")) {
			return nil, fmt.Errorf("ibmi SQL trigger: invalid entry %d", i)
		}
		row, err := externalTriggerColumns(entry[:length], library, table, name)
		if err != nil {
			return nil, fmt.Errorf("ibmi SQL trigger entry %d: %w", i, err)
		}
		ordinal := be.Uint32(entry[0x68:])
		if ordinal == 0 || seen[ordinal] {
			return nil, fmt.Errorf("ibmi SQL trigger: invalid ordinal %d", ordinal)
		}
		seen[ordinal] = true
		rows = append(rows, row)
		start += length
	}
	return rows, nil
}

func externalTriggerColumns(entry []byte, library, table string, sqlName []byte) (map[string][]byte, error) {
	be := binary.BigEndian
	groupAt := int64(be.Uint32(entry[24:]))
	if groupAt < 0x134 || groupAt > int64(len(entry))-0x68 {
		return nil, fmt.Errorf("invalid name offset")
	}
	group := entry[groupAt:]
	limit, n := int64(be.Uint32(group[20:])), int64(be.Uint32(group[28:]))
	if !bytes.HasPrefix(group, cp037("**TRG-NAME-AREA*")) || limit > int64(len(group)) || n == 0 || n > 128 || 0x68+n > limit {
		return nil, fmt.Errorf("invalid trigger name area")
	}
	if !bytes.Equal(entry[0x6d:0x6f], cp037("ON")) || entry[0x70] != 0xd9 || (entry[0x71] != 0xc1 && entry[0x71] != 0xc2) || !bytes.Contains(cp037("IUD"), entry[0x72:0x73]) {
		return nil, fmt.Errorf("unsupported activation")
	}
	var enabled string
	switch entry[0x6c] {
	case 0xc5:
		enabled = "Y"
	case 0xc4:
		enabled = "N"
	default:
		return nil, fmt.Errorf("unknown trigger state")
	}
	var mtj, safe, update string
	switch be.Uint32(entry[0x108:]) {
	case 0xf1000000, 0xf1010000:
		mtj, safe, update = "SYSVAL", "UNKNOWN", "ALWAYS"
	case 0xf2010111:
		mtj, safe, update = "RUN", "NO", "CHANGE"
	case 0xf2011011:
		mtj, safe, update = "RUN", "YES", "CHANGE"
	default:
		return nil, fmt.Errorf("unsupported external trigger controls %x", entry[0x108:0x10c])
	}
	digits := make([]byte, 13)
	for i, c := range entry[0x111:0x11e] {
		if c < 0xf0 || c > 0xf9 {
			return nil, fmt.Errorf("invalid creation date")
		}
		digits[i] = '0' + c - 0xf0
	}
	date, err := time.Parse("20060102150405", fmt.Sprintf("%02d%s", 19+int(digits[0]-'0'), digits[1:]))
	if err != nil {
		return nil, err
	}
	stamp := sqlTimestampForTime(date)
	recursive := "NO"
	if entry[0x109] == 1 {
		recursive = "YES"
	}
	word := func(s string) []byte { return cp037(fmt.Sprintf("%-8s", s)) }
	row := map[string][]byte{
		"DBXTBDLIB": group[0x5e:0x68], "DBXTBDNAME": group[0x68 : 0x68+n], "DBXTBDNAMQ": cp037("N"),
		"DBXTBTLIB": cp037(library), "DBXTBTNAME": sqlName, "DBXTBTNAMQ": cp037("N"), "DBXTBTSNAM": cp037(fmt.Sprintf("%-10s", table)),
		"DBXTBEVENT": entry[0x72:0x73], "DBXTBORIEN": entry[0x70:0x71], "DBXTBTRGTM": entry[0x71:0x72], "DBXTBORD": entry[0x68:0x6c],
		"DBXTBCRTTS": stamp[:], "DBXTBPGM": bytes.TrimRight(entry[0x50:0x5a], "\x40"), "DBXTBPGML": bytes.TrimRight(entry[0x5a:0x64], "\x40"),
		"DBXTBATR": cp037("N"), "DBXTBMODE": cp037("R"), "DBXTBARC": word(recursive), "DBXTBTSAFE": word(safe), "DBXTBMTJ": word(mtj),
		"DBXTBENAB": cp037(enabled), "DBXTBVALID": cp037("Y"), "DBXTBFLAGS": make([]byte, 8), "DBXTBDEFNR": entry[0x11e:0x128],
		"DBXTBCLAIM": cp037("A"), "DBXTBREFCT": make([]byte, 4), "DBXTBIFLAG": make([]byte, 4), "DBXTBCCSID": be.AppendUint32(nil, uint32(be.Uint16(entry[0x132:]))), "DBXTBASP": make([]byte, 4),
	}
	if entry[0x72] == 0xe4 {
		row["DBXTBUDCON"] = word(update)
	}
	return row, nil
}
