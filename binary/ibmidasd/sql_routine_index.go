package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// SQLRoutineIndex encodes the two-column schema and name key used for
// routines, distinct types and external triggers in the RS540 database catalog.
// The two varying EBCDIC identifiers are terminated separately. The leaf
// carries the one-based relative record number in physical insertion order.
func SQLRoutineIndex(keys [][2][]byte) (*SQLParameterIndex, error) {
	result := new(SQLParameterIndex)
	schemas := map[string]struct{}{}
	unique := map[string]bool{}
	records := make([]radixRecord, 0, len(keys))
	for i, pair := range keys {
		var key []byte
		for j, v := range pair {
			if len(v) > 128 {
				return nil, fmt.Errorf("ibmi routine index: oversized identifier at record %d", i+1)
			}
			// SQL identifier comparison pads with EBCDIC blanks. Identifiers
			// may retain those blanks in the catalog's varying column.
			v = bytes.TrimRight(v, "\x40")
			if len(v) == 0 {
				return nil, fmt.Errorf("ibmi routine index: invalid name or schema at record %d", i+1)
			}
			pair[j] = v
			key = append(key, v...)
			key = append(key, 0x3f, 0xff)
		}
		if unique[string(key)] {
			return nil, fmt.Errorf("ibmi routine index: duplicate key at record %d", i+1)
		}
		unique[string(key)] = true
		schemas[string(pair[0])] = struct{}{}
		row := binary.BigEndian.AppendUint32(key, uint32(i+1))
		result.Longest = max(result.Longest, len(row))
		records = append(records, radixRecord{key: key, data: row})
	}
	result.Changes[0] = uint32(len(schemas))
	result.Changes[1] = uint32(len(keys) - len(schemas))
	var err error
	result.Root, err = singleRadix4Block(records, 16*PageBytes)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// SQLTriggerAccessPath builds a nonunique index over the external trigger
// registrations. Equal column keys sort by the physical record number.
func SQLTriggerAccessPath(rows [][][]byte, nullable []bool) (*SQLParameterIndex, error) {
	if len(nullable) < 2 || len(nullable) > 3 {
		return nil, fmt.Errorf("ibmi trigger index: invalid key width")
	}
	result := new(SQLParameterIndex)
	prefixes := make([]map[string]bool, len(nullable))
	for i := range prefixes {
		prefixes[i] = make(map[string]bool)
	}
	records := make([]radixRecord, 0, len(rows))
	for i, row := range rows {
		if len(row) != len(nullable) {
			return nil, fmt.Errorf("ibmi trigger index: wrong number of key fields")
		}
		var key []byte
		for j, s := range row {
			if len(s) == 0 || len(s) > 128 {
				return nil, fmt.Errorf("ibmi trigger index: missing or oversized identifier")
			}
			if nullable[j] {
				key = append(key, 0x55)
			}
			key = append(key, bytes.TrimRight(s, "\x40")...)
			key = append(key, 0x3f, 0xff)
			prefixes[j][string(key)] = true
		}
		key = binary.BigEndian.AppendUint32(key, uint32(i+1))
		result.Longest = max(result.Longest, len(key))
		records = append(records, radixRecord{key: key, data: key})
	}
	last := 0
	for i, seen := range prefixes {
		result.Changes[i] = uint32(len(seen) - last)
		last = len(seen)
	}
	var err error
	result.Root, err = singleRadix4Block(records, 16*PageBytes)
	return result, err
}
