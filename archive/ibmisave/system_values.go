package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// RestorePartitionValues sets the hardware and console names installed in the
// RS540 QWMSYSVAL template. The optical template still names its build system.
func (o Object) RestorePartitionValues(address, library, owner, tod uint64, serial, model, console string) (storage.Reader, error) {
	if o.Name != "QWMSYSVAL" || o.Type != 0x19d2 {
		return nil, fmt.Errorf("ibmi save: expected QWMSYSVAL")
	}
	restored, err := o.RestoreDataSpace(address, library, owner, tod)
	if err != nil {
		return nil, err
	}
	if restored.Size() != 13*pageSize {
		return nil, fmt.Errorf("ibmi save: unsupported QWMSYSVAL size")
	}
	buf, err := starfile.ReadAll(restored)
	if err != nil {
		return nil, err
	}
	for _, field := range []struct {
		value  string
		length int
	}{{serial, 7}, {model, 3}, {console, 10}} {
		if len(field.value) == 0 || len(field.value) > field.length || strings.Trim(field.value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			return nil, fmt.Errorf("ibmi save: invalid partition value %q", field.value)
		}
	}
	encode := func(s string) []byte { b, _ := charmap.CodePage037.NewEncoder().Bytes([]byte(s)); return b }
	body := buf[pageSize:]
	start := int(binary.BigEndian.Uint16(body))
	if start != 0x4020 {
		return nil, fmt.Errorf("ibmi save: unsupported QWMSYSVAL directory")
	}
	for _, field := range []struct{ name, value string }{
		{"QMODEL", fmt.Sprintf("%4s", model)}, {"QSRLNBR", fmt.Sprintf("%8s", serial)}, {"QCONSOLE", fmt.Sprintf("%-10s", console)},
	} {
		key := encode(fmt.Sprintf("%-10s", field.name))
		found := false
		for i := 32; i+32 <= start; i += 32 {
			d := body[i : i+32]
			if !bytes.Equal(d[:10], key) {
				continue
			}
			off := start + int(binary.BigEndian.Uint16(d[10:]))
			size := int(binary.BigEndian.Uint16(d[12:]))
			if found || size != len(field.value) || off+size > len(body) || binary.BigEndian.Uint16(d[14:]) != 0x8400 {
				return nil, fmt.Errorf("ibmi save: invalid %s field", field.name)
			}
			copy(body[off:off+size], encode(field.value))
			found = true
		}
		if !found {
			return nil, fmt.Errorf("ibmi save: missing %s", field.name)
		}
	}
	// The current network name and the three default local names share the
	// system name derived from its serial. The latter three are identical
	// on the distribution and are followed by an eight-byte-name length
	// or network identifier. Guard the layout before replacing them.
	name := encode(fmt.Sprintf("%-8s", "S"+serial))
	if !bytes.Equal(buf[0xa1ed:0xa1f5], buf[0xa2cc:0xa2d4]) || !bytes.Equal(buf[0xa2cc:0xa2d4], buf[0xa2e0:0xa2e8]) ||
		binary.BigEndian.Uint16(buf[0xa1f5:]) != 8 || binary.BigEndian.Uint16(buf[0xa2d4:]) != 8 {
		return nil, fmt.Errorf("ibmi save: unsupported network attribute name layout")
	}
	for _, at := range []int{0xa16d, 0xa1ed, 0xa2cc, 0xa2e0} {
		copy(buf[at:at+8], name)
	}
	return bytes.NewReader(buf), nil
}
