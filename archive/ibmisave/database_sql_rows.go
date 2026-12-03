package ibmisave

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
	"golang.org/x/text/encoding/charmap"
)

// SQL tables with large-object columns use a four-byte spill length and a
// vector of four-byte cumulative offsets. Record zero contains field defaults.
type sqlStoredField struct {
	name                             string
	offset, width, capacity, ordinal int
	limit                            uint32
	nullable, varying                bool
}
type sqlStoredLayout struct {
	defaults            []byte
	fields              []sqlStoredField
	spills              int
	bitmap, offsetBytes int
}

func (g *sqlCreatedConstraints) storedLayout() (*sqlStoredLayout, error) {
	be := binary.BigEndian
	l := &sqlStoredLayout{defaults: make([]byte, g.stride)}
	l.defaults[0] = 0x80
	l.bitmap, l.offsetBytes = 9, 2
	for _, field := range g.columns {
		if be.Uint16(field[22:])&0x4000 != 0 {
			l.bitmap, l.offsetBytes = 11, 4
			break
		}
	}
	first := l.bitmap + (len(g.columns)+7)/8
	for i, f := range g.columns {
		h := g.fields[i*32:]
		k := be.Uint16(f[22:])
		c := sqlStoredField{name: textIdentifier(f[2:12]), offset: int(be.Uint16(h[6:])), width: int(be.Uint16(h[2:])), capacity: int(be.Uint16(h[14:])), ordinal: int(be.Uint16(h[12:])), nullable: f[39]&0x80 != 0}
		if k == 3 {
			// The storage descriptor carries scale and precision. The record
			// reserves packed digits plus a trailing sign nibble.
			c.width = int(be.Uint16(f[29:]))
		}
		c.limit = uint32(c.width)
		lob := k == 0x4004 || k == 0x4005 || k == 0x4006
		c.varying = k == 0x8004 || k == 0x8006 || lob
		if lob {
			c.limit = be.Uint32(h[28:])
		}
		if c.varying {
			c.width = c.capacity + 2
		}
		if c.offset < first || c.offset+c.width > len(l.defaults) {
			return nil, fmt.Errorf("ibmi SQL: column %s exceeds SQL record layout", c.name)
		}
		first = c.offset + c.width
		if c.ordinal != 0 {
			l.spills++
			if c.ordinal != l.spills {
				return nil, fmt.Errorf("invalid SQL overflow ordinal")
			}
		}
		slot := l.defaults[c.offset:first]
		def := int(be.Uint16(f[49:]))
		if c.nullable && def == 0 {
			l.defaults[l.bitmap+i/8] |= 0x80 >> uint(i%8)
		}
		switch {
		case k == 0xd:
			// The default date is 0001-01-01 even when its null bit is set.
			be.PutUint32(slot, 1721426)
		case k == 3:
			slot[len(slot)-1] = 0x0f
		case k == 2:
			for j := range slot {
				slot[j] = 0xf0
			}
		case k == 4 || k == 6:
			for j := range slot {
				slot[j] = 0x40
			}
		case lob:
			be.PutUint16(slot, uint16(c.capacity))
			for j := 2; j < len(slot); j++ {
				slot[j] = 0x40
			}
		}
		if def != 0 {
			end := def + int(be.Uint16(f[def:]))
			value := f[def+3 : end]
			if k == 0xd && f[def+2] == 6 && len(value) == 0 {
				// CURRENT TIMESTAMP is supplied by the runtime projector.
				// Record zero retains the ordinary minimum timestamp.
			} else if bytes.Equal(value, []byte{0x5c, 0xd5, 0xe4, 0xd3, 0xd3}) && c.nullable {
				l.defaults[l.bitmap+i/8] |= 0x80 >> uint(i%8)
			} else if k == 4 && len(value) >= 3 && value[0] == 0xe7 && value[1] == 0x7d && value[len(value)-1] == 0x7d {
				raw, err := charmap.CodePage037.NewDecoder().String(string(value[2 : len(value)-1]))
				if err != nil {
					return nil, err
				}
				bin, err := hex.DecodeString(raw)
				if err != nil || len(bin) != len(slot) {
					return nil, fmt.Errorf("invalid hex default for %s", c.name)
				}
				copy(slot, bin)
			} else if len(value) >= 2 && value[0] == 0x7d && value[len(value)-1] == 0x7d {
				v := bytes.ReplaceAll(value[1:len(value)-1], []byte{0x7d, 0x7d}, []byte{0x7d})
				if c.varying {
					if len(v) > c.capacity {
						return nil, fmt.Errorf("default exceeds inline capacity of %s", c.name)
					}
					be.PutUint16(slot, uint16(len(v)))
					copy(slot[2:], v)
				} else if (k == 4 || k == 6) && len(v) <= len(slot) {
					copy(slot, v)
				} else {
					return nil, fmt.Errorf("unsupported literal for %s", c.name)
				}
			} else if k == 0 {
				t, err := charmap.CodePage037.NewDecoder().Bytes(value)
				if err != nil {
					return nil, err
				}
				n, err := strconv.ParseInt(string(t), 10, c.width*8)
				if err != nil {
					return nil, err
				}
				var word [8]byte
				be.PutUint64(word[:], uint64(n))
				copy(slot, word[8-c.width:])
			} else {
				return nil, fmt.Errorf("unsupported default for %s", c.name)
			}
		}
		l.fields = append(l.fields, c)
	}
	return l, nil
}

func (l *sqlStoredLayout) record(values map[string][]byte, rrn, overflowOffset uint32) ([]byte, []byte, error) {
	be := binary.BigEndian
	row := bytes.Clone(l.defaults)
	ends := make([]byte, l.offsetBytes*l.spills)
	var overflow []byte
	count := 0
	for i, c := range l.fields {
		val, ok := values[c.name]
		bit := byte(0x80 >> uint(i%8))
		if !ok {
			if !c.nullable {
				return nil, nil, fmt.Errorf("missing non-null column %s", c.name)
			}
			row[l.bitmap+i/8] |= bit
		} else {
			count++
			row[l.bitmap+i/8] &^= bit
			slot := row[c.offset : c.offset+c.width]
			switch {
			case !c.varying:
				if len(val) != len(slot) {
					return nil, nil, fmt.Errorf("invalid width for %s", c.name)
				}
				copy(slot, val)
			case uint64(len(val)) > uint64(c.limit):
				return nil, nil, fmt.Errorf("%s exceeds declared length", c.name)
			case len(val) > c.capacity:
				if c.ordinal == 0 {
					return nil, nil, fmt.Errorf("missing spill slot for %s", c.name)
				}
				clear(slot)
				be.PutUint16(slot, 0x8000)
				overflow = append(overflow, val...)
			default:
				clear(slot)
				be.PutUint16(slot, uint16(len(val)))
				copy(slot[2:], val)
			}
		}
		if c.ordinal != 0 {
			slot := ends[(c.ordinal-1)*l.offsetBytes:]
			if l.offsetBytes == 4 {
				be.PutUint32(slot, uint32(len(overflow)))
			} else if len(overflow) <= 65535 {
				be.PutUint16(slot, uint16(len(overflow)))
			} else {
				return nil, nil, fmt.Errorf("SQL record exceeds short overflow vector")
			}
		}
	}
	if count != len(values) {
		return nil, nil, fmt.Errorf("unexpected SQL record column")
	}
	if len(overflow) == 0 {
		return row, nil, nil
	}
	tail := be.AppendUint32(nil, rrn)
	tail = append(tail, ends...)
	tail = append(tail, overflow...)
	tail = be.AppendUint32(tail, rrn)
	tail = append(tail, 0x73)
	be.PutUint16(row[1:], 1)
	be.PutUint32(row[3:], overflowOffset)
	if l.offsetBytes == 4 {
		be.PutUint32(row[7:], uint32(len(tail)))
	} else if len(tail) <= 65535 {
		be.PutUint16(row[7:], uint16(len(tail)))
	} else {
		return nil, nil, fmt.Errorf("SQL record exceeds short overflow length")
	}
	return row, tail, nil
}

func catalogRecordsBuiltin(group *sqlCreatedConstraints, name string) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var input starlark.Iterable
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "rows", &input); err != nil {
			return nil, err
		}
		layout, err := group.storedLayout()
		if err != nil {
			return nil, err
		}
		if name == "wide_records" && layout.offsetBytes != 4 {
			return nil, fmt.Errorf("ibmi SQL: expected a wide overflow vector")
		}
		var data, overflow []byte
		it := input.Iterate()
		defer it.Done()
		var item starlark.Value
		for rrn := uint32(1); it.Next(&item); rrn++ {
			row, ok := item.(*starlark.Dict)
			if !ok {
				return nil, fmt.Errorf("expected SQL row dictionary")
			}
			values := make(map[string][]byte, row.Len())
			for _, kv := range row.Items() {
				k, ok := starlark.AsString(kv[0])
				v, isBytes := kv[1].(starlark.Bytes)
				if !ok || !isBytes {
					return nil, fmt.Errorf("expected SQL column name and bytes")
				}
				values[k] = []byte(v)
			}
			record, spill, err := layout.record(values, rrn, uint32(32+len(overflow)))
			if err != nil {
				return nil, err
			}
			if len(data)+len(record)+len(layout.defaults)+32 > 1<<24 || len(overflow)+len(spill)+32 > 1<<24 {
				return nil, fmt.Errorf("SQL records exceed member segment")
			}
			data = append(data, record...)
			overflow = append(overflow, spill...)
		}
		return star.NewRecord(starlark.StringDict{"defaults": starlark.Bytes(layout.defaults), "records": starlark.Bytes(data), "overflow": starlark.Bytes(overflow)}), nil
	})
}

// residentSQLRowsBuiltin reads rows of a saved SQL member whose values all
// fit in their inline slots. Nullable fields are absent in the column map.
func residentSQLRowsBuiltin(f DatabaseFile) *starlark.Builtin {
	return starlark.NewBuiltin("resident_sql_rows", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		if len(f.Formats) != 1 || len(f.Members) != 1 || f.Members[0].storage == nil || len(f.Members[0].storage.Sections) < 2 {
			return nil, fmt.Errorf("ibmi SQL: expected one saved member and one format")
		}
		o := f.Members[0].storage
		primary, err := star.ReadAll(o.Sections[0].Data)
		if err != nil {
			return nil, err
		}
		format, err := star.ReadAll(f.Formats[0].Data)
		if err != nil {
			return nil, err
		}
		be := binary.BigEndian
		if len(format) < 127 || len(primary) < 0x420 {
			return nil, fmt.Errorf("ibmi SQL: truncated saved member")
		}
		n := int(be.Uint16(format[125:]))
		if n == 0 || n != int(be.Uint16(primary[0x400:])) || n > (len(primary)-0x420)/32 {
			return nil, fmt.Errorf("ibmi SQL: inconsistent saved fields")
		}
		fields := make([]sqlStoredField, n)
		bitmap := 9
		for i, pos := 0, 127; i < n; i++ {
			if pos+2 > len(format) {
				return nil, fmt.Errorf("ibmi SQL: truncated saved field")
			}
			size := int(be.Uint16(format[pos:]))
			if size < 40 || size > len(format)-pos {
				return nil, fmt.Errorf("ibmi SQL: invalid saved field size")
			}
			fld := format[pos : pos+size]
			slot := primary[0x420+i*32:]
			typ := be.Uint16(fld[22:])
			width := int(be.Uint16(slot[2:]))
			varying := typ == 0x8004 || typ == 0x4004 || typ == 0x4005
			if typ&0x4000 != 0 {
				bitmap = 11
			}
			if varying {
				width = 2 + int(be.Uint16(slot[14:]))
			}
			fields[i] = sqlStoredField{name: textIdentifier(fld[2:12]), width: width, offset: int(be.Uint16(slot[6:])), varying: varying, nullable: fld[39]&0x80 != 0}
			pos += size
		}
		data := o.Sections[1].Data
		var header [32]byte
		if _, err := star.ReadFullAt(data, header[:], 0); err != nil {
			return nil, err
		}
		stride, count := int(be.Uint32(header[24:])), be.Uint64(primary[0x128:])
		if stride == 0 || stride > 32767 || stride != int(be.Uint64(primary[0x178:])) || data.Size() < int64(32+stride) ||
			be.Uint16(header[:]) != 3 || be.Uint64(header[8:]) != o.Sections[0].Address || count > uint64((data.Size()-32)/int64(stride)-1) {
			return nil, fmt.Errorf("ibmi SQL: invalid resident data geometry")
		}
		for _, field := range fields {
			if field.offset < bitmap+(n+7)/8 || field.width <= 0 || field.offset+field.width > stride {
				return nil, fmt.Errorf("ibmi SQL: invalid slot for %s", field.name)
			}
		}
		result := make([]starlark.Value, 0, count)
		raw := make([]byte, stride)
		for rrn := uint64(1); rrn <= count; rrn++ {
			if _, err := star.ReadFullAt(data, raw, int64(32+rrn*uint64(stride))); err != nil {
				return nil, err
			}
			if raw[0] != 0x80 || be.Uint16(raw[1:]) != 0 {
				return nil, fmt.Errorf("ibmi SQL: record %d is deleted or requires overflow", rrn)
			}
			row := starlark.NewDict(n)
			for i, field := range fields {
				if field.nullable && raw[bitmap+i/8]&(0x80>>uint(i%8)) != 0 {
					continue
				}
				value := raw[field.offset : field.offset+field.width]
				if field.varying {
					length := int(be.Uint16(value))
					if length > len(value)-2 {
						return nil, fmt.Errorf("ibmi SQL: invalid inline length for %s", field.name)
					}
					value = value[2 : 2+length]
				}
				if err := row.SetKey(starlark.String(field.name), starlark.Bytes(value)); err != nil {
					return nil, err
				}
			}
			result = append(result, row)
		}
		return starlark.NewList(result), nil
	})
}
