// Package aixodm constructs objects using the 32-bit AIX ODM class schema
// and companion variable-length string collection supplied by the media.
package aixodm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
)

var be = binary.BigEndian

type field struct {
	name                string
	kind, offset, width int
}
type schema struct {
	data, size, count int
	fields            []field
}

func word(b []byte, i int) int { return int(be.Uint32(b[i:])) }
func align(x, a int) int       { return (x + a - 1) &^ (a - 1) }

func parse(b []byte) (schema, error) {
	var s schema
	if len(b) < 56 || word(b, 0) != 0xdcfac || word(b, 12) != 0xdcfac {
		return s, fmt.Errorf("ODM: invalid class header")
	}
	s.data, s.size, s.count = word(b, 44), word(b, 20), word(b, 4)
	start, n := word(b, 28), word(b, 24)
	if s.data > len(b) || start < 56 || start > s.data || n > (s.data-start)/40 || s.size < 12 {
		return s, fmt.Errorf("ODM: invalid class schema")
	}
	packed := false
	for i := 0; i < n; i++ {
		if word(b, start+40*i+36) != 0 {
			packed = true
		}
	}
	cursor := 12
	for i := 0; i < n; i++ {
		p := start + i*40
		name := word(b, p)
		if name >= s.data {
			return s, fmt.Errorf("ODM: invalid field name")
		}
		end := bytes.IndexByte(b[name:s.data], 0)
		if end <= 0 {
			return s, fmt.Errorf("ODM: invalid field name")
		}
		f := field{string(b[name : name+end]), word(b, p+4), word(b, p+8), word(b, p+12)}
		if word(b, p+36) != 0 {
			f.kind = 7
		}
		boundary := 1
		switch f.kind {
		case 0, 1, 2, 6:
		case 3:
			f.width = 2
			boundary = 2
		case 4, 7, 9:
			f.width = 4
			boundary = 4
		case 5:
			f.width += 8
		default:
			return s, fmt.Errorf("ODM: unsupported field %s type %d", f.name, f.kind)
		}
		if packed {
			f.offset = cursor
			// reserved descriptors use a packed four-byte collection offset.
			if f.kind != 7 {
				cursor = align(cursor, boundary)
			}
			cursor += f.width
		}
		s.fields = append(s.fields, f)
	}
	if packed {
		s.size = align(cursor, 4)
	}
	if s.size > 1<<20 || s.count > (len(b)-s.data)/s.size {
		return s, fmt.Errorf("ODM: truncated objects")
	}
	for _, f := range s.fields {
		if f.offset < 12 || f.width <= 0 || f.offset > s.size-f.width {
			return s, fmt.Errorf("ODM: invalid %s bounds", f.name)
		}
	}
	return s, nil
}

// Append preserves existing IDs and collection offsets while assigning each
// new record its ordinal in the class file.
func Append(base, stringsFile []byte, objects []map[string]string) ([]byte, []byte, error) {
	s, err := parse(base)
	if err != nil {
		return nil, nil, err
	}
	if len(objects) > ((64<<20)-s.data)/s.size-s.count {
		return nil, nil, fmt.Errorf("ODM: class too large")
	}
	out := make([]byte, align(s.data+(s.count+len(objects))*s.size, 4096))
	copy(out, base)
	var pool []byte
	poolStart := 0
	if len(stringsFile) > 0 {
		if len(stringsFile) < 28 || word(stringsFile, 0) != 0xcaa1c {
			return nil, nil, fmt.Errorf("ODM: invalid string collection")
		}
		poolStart = word(stringsFile, 24)
		used := word(stringsFile, 4)
		if poolStart < 28 || poolStart > len(stringsFile) || used > len(stringsFile)-poolStart {
			return nil, nil, fmt.Errorf("ODM: invalid string collection length")
		}
		pool = append([]byte(nil), stringsFile[:poolStart+used]...)
	}
	for j, o := range objects {
		id := s.count + j
		row := out[s.data+id*s.size:][:s.size]
		clear(row)
		be.PutUint32(row, uint32(id))
		var supplied int
		for _, f := range s.fields {
			v, ok := o[f.name]
			if !ok {
				continue
			}
			supplied++
			p := row[f.offset:][:f.width]
			switch f.kind {
			case 5:
				p = p[8:]
				fallthrough
			case 0, 1, 6:
				// odmadd reserves the final byte of fixed-width strings for NUL.
				copy(p[:len(p)-1], v)
			case 2:
				return nil, nil, fmt.Errorf("ODM: binary field %s needs binary input", f.name)
			case 7:
				if v != "" {
					if pool == nil || len(pool)+len(v) > 64<<20 {
						return nil, nil, fmt.Errorf("ODM: invalid string collection for %s", f.name)
					}
					be.PutUint32(p, uint32(len(pool)-poolStart))
					pool = append(pool, v...)
					pool = append(pool, 0)
				}
			case 3, 4, 9:
				if v == "" {
					v = "0"
				}
				n, e := strconv.ParseInt(v, 0, 64)
				if e != nil || n < -2147483648 || n > 4294967295 || f.kind == 3 && (n < -32768 || n > 65535) {
					return nil, nil, fmt.Errorf("ODM: invalid integer %q in %s", v, f.name)
				}
				if f.kind == 3 {
					be.PutUint16(p, uint16(n))
				} else {
					be.PutUint32(p, uint32(n))
				}
			}
		}
		if supplied != len(o) {
			return nil, nil, fmt.Errorf("ODM: unknown field in object %v", o)
		}
	}
	be.PutUint32(out[4:], uint32(s.count+len(objects)))
	if pool != nil {
		be.PutUint32(pool[4:], uint32(len(pool)-poolStart))
		pool = append(pool, make([]byte, align(len(pool), 4096)-len(pool))...)
	}
	return out, pool, nil
}

// ReserveLPPIDs advances the next available fileset ID in the SWVPD control
// record and returns the ID to assign to the first new fileset.
func ReserveLPPIDs(base []byte, count int) ([]byte, int, error) {
	s, err := parse(base)
	if err != nil {
		return nil, 0, err
	}
	if count < 0 {
		return nil, 0, fmt.Errorf("SWVPD: negative reservation")
	}
	if s.count == 0 {
		base, _, err = Append(base, nil, []map[string]string{{"name": "__SWVPD_CTL__", "lpp_id": "1"}})
		if err != nil {
			return nil, 0, err
		}
	}
	row := base[s.data:][:s.size]
	off := -1
	control := false
	for _, f := range s.fields {
		switch f.name {
		case "name":
			control = bytes.Equal(bytes.TrimRight(row[f.offset:][:f.width], "\x00"), []byte("__SWVPD_CTL__"))
		case "lpp_id":
			if f.kind == 3 {
				off = f.offset
			}
		}
	}
	if !control || off < 0 {
		return nil, 0, fmt.Errorf("SWVPD: invalid LPP control object")
	}
	first := int(be.Uint16(row[off:]))
	if first == 0 || count > 32767-first {
		return nil, 0, fmt.Errorf("SWVPD: exhausted LPP IDs")
	}
	out := bytes.Clone(base)
	be.PutUint16(out[s.data+off:], uint16(first+count))
	return out, first, nil
}
