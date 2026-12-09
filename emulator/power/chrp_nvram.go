package power

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// setCHRPVariables edits the common partition while leaving its header,
// extent and the other NVRAM partitions intact.
func setCHRPVariables(nvram []byte, options map[string]string) error {
	const headerSize = 16
	for start := 0; start+headerSize <= len(nvram); {
		header := nvram[start : start+headerSize]
		size := int(binary.BigEndian.Uint16(header[2:])) * headerSize
		if size < headerSize || size > len(nvram)-start {
			return fmt.Errorf("invalid CHRP NVRAM partition size at %#x", start)
		}
		if header[0] == 0x70 && bytes.Equal(bytes.TrimRight(header[4:], "\x00"), []byte("common")) {
			return replaceCHRPVariables(nvram[start+headerSize:start+size], options)
		}
		start += size
	}
	return fmt.Errorf("CHRP NVRAM has no common partition")
}

func replaceCHRPVariables(data []byte, options map[string]string) error {
	pending := maps.Clone(options)
	for key, value := range pending {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, 0) {
			return fmt.Errorf("invalid CHRP variable name or value for %q", key)
		}
	}
	var encoded []byte
	for _, part := range bytes.Split(data, []byte{0}) {
		if len(part) == 0 {
			break
		}
		key, _, valid := bytes.Cut(part, []byte{'='})
		if !valid || len(key) == 0 {
			return fmt.Errorf("invalid CHRP NVRAM variable record")
		}
		if replacement, found := pending[string(key)]; found {
			encoded = appendCHRPVariable(encoded, string(key), replacement)
			delete(pending, string(key))
		} else {
			encoded = append(append(encoded, part...), 0)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(pending)) {
		encoded = appendCHRPVariable(encoded, key, pending[key])
	}
	if len(encoded) >= len(data) {
		return fmt.Errorf("CHRP variables do not fit their NVRAM partition")
	}
	clear(data)
	copy(data, encoded)
	return nil
}

func appendCHRPVariable(data []byte, key, value string) []byte {
	data = append(data, key...)
	data = append(data, '=')
	data = append(data, value...)
	return append(data, 0)
}
