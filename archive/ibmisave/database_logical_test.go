package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/storage/star"
)

func TestSharingDirectoryBindings(t *testing.T) {
	const dir, owner, physical, logical = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	be := binary.BigEndian
	for _, tc := range []struct {
		format bool
		name   string
		kind   uint16
		ptrs   []uint64
	}{
		{false, "FILE DATA-SHARING DIRECTORY", 1, []uint64{logical + 0x1900}},
		{true, "FORMAT-SHARING DIRECTORY", 5, []uint64{physical + 0x1930, logical + 0x1900}},
	} {
		data := fileSharingDirectory(tc.format, dir, owner, 100, tc.ptrs)
		body := data[pageSize:]
		if be.Uint16(data[34:]) != 0x1950 || textIdentifier(data[36:66]) != tc.name ||
			be.Uint16(body) != 0xff || int(be.Uint16(body[2:])) != len(tc.ptrs) || be.Uint16(body[4:]) != tc.kind {
			t.Fatalf("invalid %s", tc.name)
		}
		for i, want := range tc.ptrs {
			if got := be.Uint64(body[24+16*i:]); got != want {
				t.Fatalf("%s entry %d: %#x", tc.name, i, got)
			}
		}
	}
}

func TestAdditionalLogicalDependency(t *testing.T) {
	name := bytes.Repeat([]byte{0x40}, 30)
	name[0] = 0xc1 // A
	base := DatabaseFile{Library: "QSYS", Name: "A", RawName: name}
	selected := map[string]bool{"L": true}
	d := make([]byte, 0x450)
	d[0] = 0xe2
	copy(d[0x3a0:], name[:10])
	copy(d[0x3aa:], []byte{0xd8, 0xe2, 0xe8, 0xe2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
	other := DatabaseFile{Library: "QGPL", Name: "OTHER", Description: &star.Bytes{Data: d}}
	for _, tc := range []struct {
		ptr  uint64
		want bool
	}{{0, false}, {1<<24 | 0x1900, true}} {
		binary.BigEndian.PutUint64(d[0x378:], tc.ptr)
		got, err := hasOtherLogicalDependent([]DatabaseFile{other}, base, selected)
		if err != nil || got != tc.want {
			t.Fatalf("base binding %#x: %v, %v", tc.ptr, got, err)
		}
	}
}

func TestProjectionUsesBaseFieldOrdinal(t *testing.T) {
	be := binary.BigEndian
	const width = 40
	base := make([]byte, 127+2*width)
	be.PutUint16(base[125:], 2)
	for i := range 2 {
		field := base[127+i*width:]
		be.PutUint16(field, width)
		field[2], field[12] = byte(i+1), byte(i+1)
		be.PutUint16(field[22:], 4)
		be.PutUint16(field[29:], 10)
	}
	logical := append([]byte(nil), base[:127]...)
	be.PutUint16(logical[125:], 1)
	logical = append(logical, base[127+width:]...)
	logical[127+12] = 3 // renamed column, retaining physical name at offset 2
	compiled := make([]byte, 172+32)
	be.PutUint16(compiled[188:], 4)
	be.PutUint16(compiled[190:], 10)
	table, err := projectedFields(base, logical, compiled)
	if err != nil || len(table) != 40 || be.Uint16(table[8:]) != 2 || be.Uint16(table[12:]) != 10 {
		t.Fatalf("renamed projection returned %x, %v", table, err)
	}
	logical[127+2] = 4
	table, err = projectedFields(base, logical, compiled)
	if err != nil || table != nil {
		t.Fatalf("unknown source field returned %x, %v", table, err)
	}
}

func TestLogicalMemberBaseNames(t *testing.T) {
	const count = 2
	const n = 171 + 20*count
	data := make([]byte, (n+31)&^15)
	be := binary.BigEndian
	be.PutUint32(data, n)
	// File F1's member M1 uses physical member M2 through two bindings.
	name := []byte{0xd4, 0xf1, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}
	copy(data[4:14], name)
	be.PutUint32(data[16:], 112)
	be.PutUint32(data[20:], 2+20*count)
	be.PutUint64(data[120:], 1<<24|0xd10)
	be.PutUint16(data[128:], count)
	for i := range count {
		row := data[130+20*i:]
		copy(row, name)
		row[1] = 0xf2
		be.PutUint16(row[10:], uint16(i+1))
	}
	raw := bytes.Repeat([]byte{0x40}, 30)
	copy(raw, []byte{0xc6, 0xf1})
	f := DatabaseFile{Name: "F1", RawName: raw, logicalAttributes: &star.Bytes{Data: data}}
	memberName, err := f.logicalMemberName()
	if err != nil || !bytes.Equal(memberName[:10], raw[:10]) || !bytes.Equal(memberName[10:20], name) {
		t.Fatalf("logical member name %x, %v", memberName, err)
	}
	got, err := f.logicalMemberBaseNames(count)
	if err != nil || len(got) != 2 || got[0] != "M2" || got[1] != "M2" {
		t.Fatalf("base-member selectors %v, %v", got, err)
	}
	be.PutUint16(data[160:], 1)
	if _, err = f.logicalMemberBaseNames(count); err == nil {
		t.Fatal("accepted repeated base binding number for a single-base construction")
	}
	second := bytes.Clone(data)
	second[5] = 0xf3 // M3
	be.PutUint64(second[120:], 2<<24|0xd10)
	f.logicalAttributes = &star.Bytes{Data: append(bytes.Clone(data), second...)}
	members, err := f.logicalMembers(count)
	if err != nil || len(members) != 2 || members[0].name != "M1" || members[1].name != "M3" ||
		members[1].descriptor != 2<<24 || members[1].attributes.Size() != int64(len(data)) {
		t.Fatalf("logical member chain %v, %v", members, err)
	}
	for _, member := range members {
		if len(member.selectors) != 2 || member.selectors[0] != (logicalMemberSelector{"M2", 1}) || member.selectors[1] != member.selectors[0] {
			t.Fatalf("repeated format selector lost: %v", member.selectors)
		}
	}
	f.logicalAttributes = &star.Bytes{Data: append(data, second[:len(second)-1]...)}
	if got, err := f.logicalMembers(count); err != nil || got != nil {
		t.Fatalf("partial final member %v, %v", got, err)
	}
}

func TestDDSSubstringProjection(t *testing.T) {
	be := binary.BigEndian
	base := make([]byte, 127+81)
	be.PutUint16(base[125:], 1)
	source := base[127:]
	be.PutUint16(source, 81)
	source[2], source[12] = 0xc1, 0xc1
	be.PutUint16(source[22:], 0x8004)
	be.PutUint16(source[29:], 10) // Eight data bytes and a two-byte length.
	logical := make([]byte, 127+182+81)
	be.PutUint16(logical[125:], 2)
	slice := logical[127:309]
	be.PutUint16(slice, 182)
	slice[2], slice[12], slice[166] = 0xc1, 0xc2, 0xc1
	be.PutUint16(slice[22:], 4)
	be.PutUint16(slice[29:], 3)
	be.PutUint16(slice[148:], 1)
	be.PutUint16(slice[176:], 1)
	be.PutUint16(slice[178:], 6)
	be.PutUint16(slice[180:], 8)
	copy(logical[309:], source)
	columns := mappedColumns(base, logical)
	if len(columns) != 2 || columns[0] != (mappedColumn{source: 1, start: 6, end: 8}) || columns[1] != (mappedColumn{source: 1}) {
		t.Fatalf("slice and whole source mapped to %v", columns)
	}
	compiled := make([]byte, 172+16)
	be.PutUint16(compiled[172:], 4)
	be.PutUint16(compiled[174:], 8)
	compiled[179] = 0x80
	table := mappedExpressions(compiled, columns)
	if len(table) != 356 {
		t.Fatalf("expression table length %d", len(table))
	}
	first, full := table[32:], table[128:]
	if be.Uint32(first[4:]) != 6 || be.Uint32(first[8:]) != 8 || be.Uint16(first[36:]) != 3 || first[38] != 0 ||
		be.Uint16(full[2:]) != 1 || be.Uint16(full[36:]) != 8 || full[38] != 0x80 {
		t.Fatal("expression table lost substring bounds or whole varying field")
	}
	// The two-byte length prefix is outside the DDS character range.
	be.PutUint16(slice[178:], 7)
	be.PutUint16(slice[180:], 9)
	if got := mappedColumns(base, logical); got != nil {
		t.Fatalf("accepted substring beyond the end of the source: %v", got)
	}
}

func TestFixedCharacterViews(t *testing.T) {
	be := binary.BigEndian
	const fieldSize = 81
	base := make([]byte, 127+2*fieldSize)
	be.PutUint16(base[125:], 2)
	for i := range 2 {
		field := base[127+i*fieldSize:]
		be.PutUint16(field, fieldSize)
		field[2], field[12] = byte(i+1), byte(i+1)
		be.PutUint16(field[22:], 4)
		be.PutUint16(field[29:], 24)
	}
	be.PutUint16(base[127+22:], 0x8004)
	logical := bytes.Clone(base)
	be.PutUint16(logical[127+22:], 4)
	be.PutUint16(logical[127+29:], 22)
	be.PutUint16(logical[127+fieldSize+29:], 30)
	got := mappedColumns(base, logical)
	if len(got) != 2 || got[0] != (mappedColumn{source: 1, fixedView: true}) || got[1] != (mappedColumn{source: 2, padding: 6}) {
		t.Fatalf("fixed view and widened field mapped to %v", got)
	}
	be.PutUint16(logical[127+29:], 23)
	if got := mappedColumns(base, logical); got != nil {
		t.Fatalf("accepted a fixed view longer than its source: %v", got)
	}
}
