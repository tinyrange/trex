package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/storage/star"
)

func TestDatabaseFileFormats(t *testing.T) {
	// The first format ends on a paragraph, the second is unaligned and
	// crosses 64 KiB. A zero-format logical file still has its description.
	const desc = 0x420
	first := 80 + desc
	second := first + 80
	end := second + 0x10070
	data := make([]byte, end)
	be := binary.BigEndian
	be.PutUint32(data[4:], uint32(end-16))
	be.PutUint32(data[16:], desc+32)
	be.PutUint32(data[20:], uint32(end-16))
	be.PutUint32(data[24:], 2)
	be.PutUint32(data[28:], 0xfc9c0040)
	data[64] = 0xc0
	be.PutUint32(data[66:], desc)
	be.PutUint32(data[first+46:], 64)
	be.PutUint32(data[second+46:], 0x1006e)
	src := &star.Bytes{Data: data}
	f, err := databaseFileAttributes(src)
	if err != nil || len(f.Formats) != 2 || f.Formats[1].Data.Size() != 0x1006e || f.Description.Size() != desc || f.Public != 0x40 || f.ownerRights != 0xfc1c {
		t.Fatalf("unexpected file definition %+v, %v", f, err)
	}
	for _, test := range []struct{ at, value int }{{4, end}, {16, desc + 33}, {20, end - 17}, {24, 0xffffffff}, {first + 46, 63}, {second + 46, 0x10071}} {
		old := be.Uint32(data[test.at:])
		be.PutUint32(data[test.at:], uint32(test.value))
		if _, err = databaseFileAttributes(src); err == nil {
			t.Errorf("accepted invalid field at %#x", test.at)
		}
		be.PutUint32(data[test.at:], old)
	}
	be.PutUint32(data[24:], 0)
	be.PutUint32(data[20:], uint32(first-16))
	f, err = databaseFileAttributes(src)
	if err != nil || len(f.Formats) != 0 {
		t.Fatalf("zero-format file: %v", err)
	}
}

func TestSQLConstraintKinds(t *testing.T) {
	be := binary.BigEndian
	data := make([]byte, 0x80+16+32)
	be.PutUint32(data[16:], 2)
	be.PutUint32(data[20:], 0x80)
	be.PutUint32(data[24:], uint32(len(data)))
	be.PutUint32(data[0x80:], 16)
	be.PutUint16(data[0x84:], 0xd7c9)
	be.PutUint32(data[0x90:], 32)
	be.PutUint16(data[0x94:], 0xc3d5)
	got, err := sqlConstraintKinds(data)
	if err != nil || len(got) != 2 || got[0] != 0xd7c9 || got[1] != 0xc3d5 {
		t.Fatalf("constraint definitions in save order: %x, %v", got, err)
	}
	for _, change := range []struct {
		off   int
		value uint32
	}{
		{16, 0xffffffff}, {16, 1}, {20, 0x70}, {24, 0x80}, {0x80, 0}, {0x90, 17}, {0x90, 48},
	} {
		old := be.Uint32(data[change.off:])
		be.PutUint32(data[change.off:], change.value)
		if _, err := sqlConstraintKinds(data); err == nil {
			t.Errorf("accepted word %#x at offset %#x", change.value, change.off)
		}
		be.PutUint32(data[change.off:], old)
	}
}

func TestDatabaseMemberAttributes(t *testing.T) {
	const start = 80 + 0x420
	const first = 208  // 16 + 178 bytes, rounded to a paragraph
	const second = 224 // 16 + 202 bytes, rounded to a paragraph
	data := make([]byte, start+first+second+32)
	be := binary.BigEndian
	be.PutUint32(data, 3) // There is also a trailing non-member attribute.
	be.PutUint32(data[4:], uint32(len(data)-16))
	be.PutUint32(data[16:], 0x420+32)
	be.PutUint32(data[20:], start-16)
	be.PutUint32(data[28:], 0xff9c3f10)
	be.PutUint16(data[64:], 0xc868)
	be.PutUint32(data[66:], 0x420)
	for i, off := range []int{start, start + first} {
		be.PutUint32(data[off:], []uint32{178, 202}[i])
		copy(data[off+4:], []byte{0xd4, 0xf1 + byte(i), 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
		be.PutUint64(data[off+120:], uint64(i+1)<<24|0xd10)
	}
	src := &star.Bytes{Data: data}
	f, err := databaseFileAttributes(src)
	if err != nil || len(f.Members) != 2 || f.Members[0].Name != "M1" || f.Members[0].Attributes.Size() != 194 ||
		f.Members[1].Name != "M2" || f.Members[1].Descriptor != 2<<24 || f.Members[1].Attributes.Size() != 218 || f.standalone {
		t.Fatalf("member attributes %+v, %v", f, err)
	}
	be.PutUint32(data[4:], start+first+4-16)
	if _, err := databaseFileAttributes(src); err == nil {
		t.Fatal("accepted incomplete second member")
	}
}

func TestRestoreEmptyPhysicalFile(t *testing.T) {
	be := binary.BigEndian
	const (
		descSize   = 0x420
		fieldSize  = 40
		layoutSize = 172 + 16
		file       = 1 << 24
		format     = 2 << 24
	)
	desc := make([]byte, descSize)
	be.PutUint16(desc, 0xc068)
	be.PutUint32(desc[0xac:], descSize)
	be.PutUint32(desc[0xb0:], layoutSize)
	be.PutUint32(desc[0x15c:], descSize+layoutSize)
	be.PutUint64(desc[0x388:], 0x7001900)
	schema := make([]byte, 127+fieldSize)
	be.PutUint64(schema[8:], 0x8001900)
	be.PutUint16(schema[125:], 1)
	field := schema[127:]
	be.PutUint16(field, fieldSize)
	be.PutUint16(field[22:], 3)
	be.PutUint16(field[29:], 5)
	be.PutUint16(field[31:], 9)
	be.PutUint16(field[33:], 2)
	f := DatabaseFile{standalone: true, RawName: make([]byte, 30), Public: 0x40, Description: &star.Bytes{Data: desc}, Formats: []RecordFormat{{Data: &star.Bytes{Data: schema}}}}
	restore := func() ([]byte, []byte, error) {
		return f.RestoreEmptyPhysical(file, format, 3<<24, 4<<24, 5<<24, 6, true)
	}
	p, s, err := restore()
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 8192 || len(s) != 8192 || be.Uint64(p[pageSize+0x388:]) != format+0x1900 || be.Uint64(s[pageSize+8:]) != file+0x1900 ||
		be.Uint32(p[pageSize+descSize+172:]) != 0x00030209 || be.Uint64(s[0x68:]) != 0 || be.Uint16(s[34:]) != 0x1951 || p[0xc8] != 0x20 {
		t.Fatalf("incorrect restored database bindings or numeric field")
	}
	if be.Uint64(schema[8:]) != 0x8001900 || be.Uint64(desc[0x388:]) != 0x7001900 {
		t.Fatal("modified a borrowed catalog")
	}
	be.PutUint64(desc[0x118:], 0x81001900)
	if p, _, err = restore(); err != nil || p != nil {
		t.Fatal("accepted an independent file with an unresolved shared-data directory", err)
	}
	be.PutUint64(desc[0x118:], 0)
	t.Run("Unicode graphic field geometry", func(t *testing.T) {
		d := bytes.Clone(desc)
		be.PutUint16(d, 0xc06a)
		saved := make([]byte, 127+81)
		copy(saved, schema[:127])
		field := saved[127:]
		be.PutUint16(field, 81)
		be.PutUint16(field[22:], 0x8005)
		be.PutUint16(field[29:], 256)
		be.PutUint16(field[31:], 127)
		be.PutUint16(field[75:], 32)
		be.PutUint16(field[79:], 1200)
		graphic := f
		graphic.Description = &star.Bytes{Data: d}
		graphic.Formats = []RecordFormat{{Data: &star.Bytes{Data: saved}}}
		build := func() ([]byte, []byte, error) {
			return graphic.RestoreEmptyPhysical(file, format, 3<<24, 4<<24, 5<<24, 0, false)
		}
		data, _, err := build()
		if err != nil || len(data) < pageSize+descSize+layoutSize {
			t.Fatal("graphic field restore", err)
		}
		entry := data[pageSize+descSize+172:]
		if be.Uint64(entry) != 0x0006007f002000a0 || entry[10] != 0x20 || be.Uint16(data[pageSize:]) != 0xc06a {
			t.Fatal("graphic character count, allocation, flags or file kind")
		}
		be.PutUint16(field[29:], 255)
		if data, _, err := build(); err != nil || data != nil {
			t.Fatal("accepted inconsistent Unicode byte width", err)
		}
	})
	t.Run("varying DBCS field", func(t *testing.T) {
		saved := make([]byte, 127+81)
		copy(saved, schema[:127])
		col := saved[127:]
		be.PutUint16(col, 81)
		be.PutUint16(col[22:], 0x8006)
		be.PutUint16(col[29:], 42)
		col[35] = 0xd6
		be.PutUint16(col[75:], 15)
		dbcs := f
		dbcs.Formats = []RecordFormat{{Data: &star.Bytes{Data: saved}}}
		build := func() ([]byte, []byte, error) {
			return dbcs.RestoreEmptyPhysical(file, format, 3<<24, 4<<24, 5<<24, 6, false)
		}
		p, _, err := build()
		if err != nil || p == nil || be.Uint64(p[pageSize+descSize+172:]) != 0x00090028000f0080 {
			t.Fatal("varying DBCS maximum and inline allocation", err)
		}
		be.PutUint16(col[75:], 41)
		if _, _, err := build(); err == nil {
			t.Fatal("accepted excessive DBCS inline allocation")
		}
	})
	t.Run("external decimal field table", func(t *testing.T) {
		d := append([]byte(nil), desc...)
		const tableOffset = descSize + layoutSize
		be.PutUint32(d[descSize-0x5d:], tableOffset)
		be.PutUint32(d[descSize-0x59:], 40)
		be.PutUint32(d[0x15c:], tableOffset+40)
		saved := append([]byte(nil), schema...)
		saved[127+39] = 0x80
		external := f
		external.Description = &star.Bytes{Data: d}
		external.Formats = []RecordFormat{{Data: &star.Bytes{Data: saved}}}
		p, _, err := external.RestoreEmptyPhysical(file, format, 3<<24, 4<<24, 5<<24, 6, false)
		if err != nil || len(p) != 8192 {
			t.Fatal("restore external field table", err)
		}
		table := p[pageSize+tableOffset:]
		if be.Uint64(table) != 0x0000002801020001 || be.Uint64(table[8:]) != 0x0001000302090000 ||
			p[pageSize+descSize+172+6] != 2 {
			t.Fatal("external field table or nullable decimal field")
		}
		be.PutUint32(d[descSize-0x5d:], tableOffset+8)
		if p, _, err = external.RestoreEmptyPhysical(file, format, 3<<24, 4<<24, 5<<24, 6, false); err != nil || p != nil {
			t.Fatal("accepted misplaced external field table", err)
		}
	})
	t.Run("source physical in user library", func(t *testing.T) {
		sourceDesc := append([]byte(nil), desc...)
		be.PutUint16(sourceDesc, 0xc868)
		source := f
		source.Description = &star.Bytes{Data: sourceDesc}
		p, s, err := source.restorePhysical(file, format, 3<<24, 4<<24, 5<<24, 6, physicalRestoreOptions{ccsid: 37, userLibrary: true})
		if err != nil || len(p) != 8192 || len(s) != 8192 {
			t.Fatal("restore source physical file", err)
		}
		if be.Uint16(p[pageSize:]) != 0xc868 || p[0xc9] != 1 || s[0xc9] != 0 {
			t.Fatal("source physical file or record format flags")
		}
		source.standalone = false
		if p, _, err = source.restorePhysical(file, format, 3<<24, 4<<24, 5<<24, 6, physicalRestoreOptions{ccsid: 37, userLibrary: true}); err != nil || p != nil {
			t.Fatal("restored a populated source file as empty", err)
		}
	})
	t.Run("install CCSID", func(t *testing.T) {
		charSchema := make([]byte, 127+81)
		copy(charSchema, schema[:127])
		charField := charSchema[127:]
		be.PutUint16(charField, 81)
		be.PutUint16(charField[22:], 4)
		be.PutUint16(charField[29:], 32)
		be.PutUint16(charField[79:], 0xffff)
		be.PutUint32(charSchema[29:], 0xffffffff)
		be.PutUint16(charSchema[33:], 0xffff)
		charFile := f
		charFile.Formats = []RecordFormat{{Data: &star.Bytes{Data: charSchema}}}
		for flags, want := range map[uint16]uint16{0x184: 37, 0x186: 0xffff} {
			be.PutUint16(charSchema[44:], flags)
			_, result, err := charFile.RestoreEmptyPhysicalWithCCSID(file, format, 3<<24, 4<<24, 5<<24, 6, false, 37)
			if err != nil || len(result) < pageSize+len(charSchema) {
				t.Fatal("restore character format", err)
			}
			r := result[pageSize:]
			if be.Uint16(r[29:]) != want || be.Uint16(r[127+79:]) != want || be.Uint16(charField[79:]) != 0xffff {
				t.Fatalf("format %04x: incorrect character encoding", flags)
			}
		}
	})
	be.PutUint16(field, fieldSize+1)
	if _, _, err = restore(); err == nil {
		t.Fatal("accepted truncated field")
	}
}
