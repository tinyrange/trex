package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// SQLTableFieldCatalog projects an RS540 physical file's 1951 record format
// into QADBIFLD rows in external column order. LF and IX describe logical
// files with one binding inheriting the entire physical format.
// The owning library, table and profile use system names. The SQL name may
// be longer than its system name. Values use the registry's stored encoding.
func SQLTableFieldCatalog(format []byte, library, table, sqlName, owner, attribute string) ([]map[string][]byte, error) {
	be := binary.BigEndian
	for _, name := range []string{library, table, owner} {
		if !ValidSQLSystemName(name) {
			return nil, fmt.Errorf("ibmi SQL field catalog: invalid system name %q", name)
		}
	}
	inherited := attribute == "LF" || attribute == "IX"
	if !inherited && attribute != "TB" && attribute != "PF" {
		return nil, fmt.Errorf("ibmi SQL field catalog: unsupported file attribute %q", attribute)
	}
	if sqlName == "" {
		sqlName = table
	}
	longName := cp037(sqlName)
	if len(longName) == 0 || len(longName) > 128 || len(format) < 127 {
		return nil, fmt.Errorf("ibmi SQL field catalog: invalid table name or format")
	}
	end := int(be.Uint32(format[39:]))
	if end == 0 {
		// DDS formats without a trailing SQL area end at the used format size.
		end = int(be.Uint32(format[46:]))
	}
	if end < 127 || end > len(format) {
		return nil, fmt.Errorf("ibmi SQL field catalog: invalid field area")
	}
	count := int(be.Uint16(format[125:]))
	if count == 0 || count > (end-127)/144 {
		return nil, fmt.Errorf("ibmi SQL field catalog: invalid field count")
	}
	padded := func(v string) []byte { return cp037(fmt.Sprintf("%-10s", v)) }
	rows := make([]map[string][]byte, 0, count)
	pos := 127
	for i := range count {
		if pos+144 > end {
			return nil, fmt.Errorf("ibmi SQL field catalog: truncated column %d", i+1)
		}
		n := int(be.Uint16(format[pos:]))
		if n < 144 || n > end-pos {
			return nil, fmt.Errorf("ibmi SQL field catalog: invalid size for column %d", i+1)
		}
		f := format[pos : pos+n]
		pos += n
		row := map[string][]byte{
			"DBILIB": padded(library), "DBIFIL": padded(table), "DBIFMT": format[52:62],
			"DBIFLD": f[2:12], "DBIATR": cp037(attribute), "DBIREL": cp037("Y"),
			"DBILFI": longName, "DBIOWN": padded(owner), "DBILFQ": cp037("N"), "DBIINT": f[2:12],
			"DBIPOS": be.AppendUint16(nil, uint16(i+1)), "DBIUPD": cp037("Y"),
			"DBIFMP": be.AppendUint16(nil, 1), "DBILB2": cp037(library),
		}
		if err := sqlTableFieldValues(f, row); err != nil {
			return nil, fmt.Errorf("ibmi SQL field catalog: column %d: %w", i+1, err)
		}
		if inherited {
			row["DBIDFI"] = cp037("N")
			delete(row, "DBIDFT")
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func sqlTableFieldValues(f []byte, row map[string][]byte) error {
	be := binary.BigEndian
	row["DBILFL"] = bytes.TrimRight(f[2:12], "\x40")
	if off := int(be.Uint16(f[53:])); off != 0 {
		if off < 144 || off > len(f)-10 || be.Uint16(f[off:]) != 8 {
			return fmt.Errorf("invalid long-name entry")
		}
		n := int(be.Uint16(f[off+8:]))
		if n == 0 || n > 128 || n > len(f)-off-10 {
			return fmt.Errorf("invalid long-name length")
		}
		row["DBILFL"] = f[off+10 : off+10+n]
	}
	if n := int(be.Uint16(f[67:])); n != 0 {
		off := int(be.Uint16(f[69:]))
		if off < 144 || off > len(f)-n {
			return fmt.Errorf("invalid column heading")
		}
		lines := bytes.Split(f[off:off+n], []byte{0xff})
		var heading []byte
		for i, line := range lines {
			if i != 0 {
				heading = append(heading, bytes.Repeat([]byte{0x40}, max(0, 20*i-len(heading)))...)
			}
			heading = append(heading, line...)
		}
		row["DBIHDG"] = heading
	}
	if n := int(be.Uint16(f[55:])); n != 0 {
		off := int(be.Uint16(f[57:]))
		if off < 144 || off > len(f)-n || n > 50 {
			return fmt.Errorf("invalid field text")
		}
		row["DBITXT"] = bytes.TrimRight(f[off:off+n], "\x40")
	}
	kind := be.Uint16(f[22:])
	width := uint32(be.Uint16(f[29:]))
	internal, length := width, width
	var code, sql, implicit string
	numeric := kind <= 3
	switch kind {
	case 1:
		if width != 4 && width != 8 {
			return fmt.Errorf("invalid floating point width %d", width)
		}
		code, sql, implicit = "F", "FLOAT", "0"
	case 2, 3:
		code, sql, implicit = "S", "NUMERIC", "0"
		if kind == 3 {
			code, sql = "P", "DECIMAL"
		}
		length = uint32(be.Uint16(f[31:]))
	case 0:
		sql = map[uint32]string{2: "SMALLINT", 4: "INTEGER", 8: "BIGINT"}[width]
		if sql == "" {
			return fmt.Errorf("unsupported integer width %d", width)
		}
		code, implicit = "B", "0"
	case 4, 0x8004, 6, 0x8006:
		code, sql, implicit = "A", "CHAR", "' '"
		if f[35] == 0xc8 {
			code = "H"
		} else if f[35] == 0xc2 {
			code, sql = "5", "BINARY"
		}
		if kind == 6 || kind == 0x8006 {
			if f[35] != 0xc5 && f[35] != 0xd6 {
				return fmt.Errorf("invalid mixed character type")
			}
			if f[35] == 0xc5 {
				code = "E"
			} else {
				code = "O"
			}
		}
		if kind == 0x8004 || kind == 0x8006 {
			if width < 2 {
				return fmt.Errorf("short VARCHAR")
			}
			length, sql, implicit = width-2, "VARCHAR", "''"
		}
	case 5, 0x8005:
		code, sql, implicit = "G", "GRAPHIC", "N'\x0e  \x0f'"
		if kind == 0x8005 {
			if width < 2 {
				return fmt.Errorf("short VARGRAPHIC")
			}
			length -= 2
			sql, implicit = "VARG", "N''"
			if be.Uint16(f[79:]) == 1200 {
				implicit = "''"
			}
		}
		length /= 2
	case 0xb, 0xc:
		internal, length, code, sql, implicit = 4, 4, "L", "DATE", "CURRENT_DATE"
		if kind == 0xc {
			internal, length, code, sql, implicit = 3, 3, "T", "TIME", "CURRENT_TIME"
		}
		row["DBIDLN"] = be.AppendUint16(nil, 0)
	case 0xd:
		internal, length, code, sql, implicit = 10, 10, "Z", "TIMESTMP", "CURRENT_TIMESTAMP"
		row["DBIDLN"] = be.AppendUint16(nil, 6)
	case 0x4004, 0x4005, 0x4006:
		length = be.Uint32(f[100:])
		code, sql = "2", "CLOB"
		if kind == 0x4005 {
			code, sql = "3", "DBCLOB"
		} else if be.Uint16(f[79:]) == 65535 {
			code, sql = "1", "BLOB"
		}
		implicit = sql + "('')"
		internal = uint32(min(uint64(length)+29, 0x7fffffff))
		if kind == 0x4005 {
			internal = length/2 + 14
		}
	default:
		return fmt.Errorf("unsupported SQL field type %#x", kind)
	}
	row["DBITYP"] = cp037(fmt.Sprintf("%-8s", sql))
	row["DBIITP"] = cp037(code)
	row["DBIFLN"] = be.AppendUint32(nil, length)
	row["DBIILN"] = be.AppendUint32(nil, internal)
	if kind == 1 {
		precision := uint16(23)
		if width == 8 {
			precision = 49
			if be.Uint16(f[31:]) == 16 {
				precision = 52
			}
		}
		row["DBINLN"] = be.AppendUint16(nil, precision)
		row["DBIRDX"] = be.AppendUint16(nil, 2)
	} else if numeric {
		row["DBINLN"] = f[31:33]
		row["DBINSC"] = f[33:35]
		row["DBIRDX"] = be.AppendUint16(nil, 10)
	} else {
		row["DBICCC"] = be.AppendUint32(nil, uint32(be.Uint16(f[79:])))
		if kind != 0xd && kind != 0xb && kind != 0xc {
			octets := length
			if kind == 0x4005 || kind == 5 || kind == 0x8005 {
				octets *= 2
			}
			row["DBICLN"] = be.AppendUint32(nil, octets)
			row["DBICNC"] = be.AppendUint32(nil, length)
		}
	}
	row["DBINUL"] = cp037("N")
	if f[39]&0x80 != 0 {
		row["DBINUL"] = cp037("Y")
	}
	row["DBIDFI"] = cp037("N")
	if f[39]&0x40 == 0 {
		row["DBIDFI"] = cp037("Y")
		if off := int(be.Uint16(f[49:])); off != 0 {
			if off < 144 || off > len(f)-3 {
				return fmt.Errorf("invalid default value offset")
			}
			n := int(be.Uint16(f[off:]))
			if n < 3 || n > len(f)-off {
				return fmt.Errorf("invalid default value length")
			}
			value := f[off+3 : off+n]
			switch f[off+2] {
			case 0, 0x40:
				row["DBIDFT"] = value
			case 0x20:
				if !bytes.Equal(value, cp037("*NULL")) {
					return fmt.Errorf("unsupported DDS default")
				}
				row["DBIDFT"] = []byte{}
			case 6:
				row["DBIDFT"] = cp037("CURRENT_TIMESTAMP")
			case 0x30:
				if !bytes.Equal(value, cp037("*NULL")) {
					return fmt.Errorf("unsupported special default")
				}
				row["DBIDFT"] = cp037("NULL")
			default:
				return fmt.Errorf("unsupported SQL default")
			}
		} else if f[39]&0x80 == 0 && implicit != "" {
			row["DBIDFT"] = cp037(implicit)
		}
	}
	return nil
}
