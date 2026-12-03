package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSQLParameterRows(t *testing.T) {
	const ddl = "CREATE FUNCTION ITEMS (CATALOG VARCHAR(128)) RETURNS TABLE (ITEM_COUNT INTEGER, /* SQL heading */ LONG_PARAMETER_NAME_X CHAR(40)) LANGUAGE SQL"
	rows, err := SQLParameterRows([]SQLRegistration{{Schema: "QSYS2", Statement: ddl}, {Schema: "QSYS2", Statement: "CREATE FUNCTION ITEMS (IN ITEM INT) RETURNS BIGINT LANGUAGE C PARAMETER STYLE GENERAL"}})
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if len(rows.Records) != 5*192 {
		t.Fatalf("records %d", len(rows.Records))
	}
	column := rows.Records[2*192 : 3*192]
	if be.Uint32(column[56:]) != 3 || column[144] != cp037("R")[0] || be.Uint16(column[68:]) != 0x8000 || be.Uint32(column[3:]) != 32 ||
		be.Uint32(rows.Overflow) != 3 || be.Uint16(rows.Overflow[8:]) != 21 || !bytes.Equal(rows.Overflow[18:39], cp037("LONG_PARAMETER_NAME_X")) {
		t.Fatalf("table result and spill %x, %x", column, rows.Overflow)
	}
	last := rows.Records[4*192:]
	if !bytes.Equal(last[26:36], cp037("ITEMS00001")) || last[144] != cp037("C")[0] || !bytes.Equal(last[138:140], cp037("NO")) ||
		be.Uint32(last[112:]) != 19 {
		t.Fatalf("overloaded scalar %x", last)
	}
}

func TestSQLParameterIndexOverflowKey(t *testing.T) {
	const ddl = "CREATE PROCEDURE DB2_TEST_WITH_LONG_SPECIFIC_NAME(IN A INTEGER) LANGUAGE SQL"
	d, err := SQLParameterRows([]SQLRegistration{{Schema: "QSYS2", Statement: ddl}})
	if err != nil {
		t.Fatal(err)
	}
	index, err := d.Index()
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	root := index.Root
	start := int(be.Uint32(root) & 0xffffff)
	side := int(cp037("Q")[0] & 1)
	terminal := be.Uint32(root[start+side*4:])
	slot := int(terminal) & (len(root) - 1)
	key := append(cp037("QSYS2"), 0x3f, 0xff)
	key = append(key, cp037("DB2_TEST_WITH_LONG_SPECIFIC_NAME")...)
	key = append(key, 0x3f, 0xff, 0x80, 0, 0, 1, 0x55, cp037("P")[0], 0x3f, 0xff, 0, 0, 0, 1)
	if n := int(terminal>>21) + 1; n != len(key) || !bytes.Equal(root[slot:slot+n], key) {
		t.Fatalf("primary key mismatch: %x", terminal)
	}
	d.Overflow[len(d.Overflow)-1] = 0
	if _, err = d.Index(); err == nil {
		t.Fatal("accepted broken overflow record")
	}
}

func TestSQLRoutineArguments(t *testing.T) {
	decls := []SQLRegistration{
		{Schema: "QSYS2", Statement: "CREATE FUNCTION ITEMS (A VARBINARY(16), B VARCHAR(16) FOR BIT DATA) RETURNS TABLE (C INTEGER) LANGUAGE SQL"},
		{Schema: "QSYS2", Statement: "CREATE DISTINCT TYPE QSYS2/ROWID AS VARCHAR(40) ALLOCATE(26) FOR BIT DATA"},
		{Schema: "QSYS2", Statement: "CREATE PROCEDURE NOARGS () LANGUAGE C"},
	}
	got, err := RoutineArguments(decls)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]byte{{3, 0x8c, 1, 0xc0}, {1, 0xc0}, {3, 0x88}, {}}
	if len(got) != len(want) {
		t.Fatalf("got %d signatures", len(got))
	}
	for i := range got {
		if !bytes.Equal(got[i].Signature, want[i]) {
			t.Fatalf("routine %d: got %x, want %x", i, got[i].Signature, want[i])
		}
	}
}

func TestSQLTimestamp(t *testing.T) {
	// 2026-11-30 09:58:43.515000, the first installed QDBSTRSS row.
	tod := uint64(0x4a2fec4c82000000) + uint64(1796032723515000)*4096
	if stamp := sqlTimestamp(tod); stamp != [10]byte{0, 0x25, 0x8e, 0xbf, 0x09, 0x58, 0x43, 0x51, 0x50, 0} {
		t.Fatalf("timestamp %x", stamp)
	}
}

func TestSQLRoutineColumns(t *testing.T) {
	decls := []SQLRegistration{
		{Schema: "QSYS2", Statement: "CREATE PROCEDURE A (IN I INT, OUT V INT) LANGUAGE C EXTERNAL NAME 'QSYS/PGM(MixedCase)' PARAMETER STYLE GENERAL WITH NULLS RESULT SETS 1"},
		{Schema: "QSYS2", Statement: "CREATE PROCEDURE B () LANGUAGE SQL BEGIN\tSET X=' it''s /*Text*/ '; END"},
	}
	rows, err := SQLRoutineCatalog(decls, "QLPINSTALL", `"SYSIBM","SYSTEM"`, 0x4a2fec4c82000000)
	if err != nil {
		t.Fatal(err)
	}
	a, b := rows[0], rows[1]
	if !bytes.Equal(a["EXTNAME"], cp037("QSYS/PGM(MixedCase)")) || !bytes.Equal(a["PARM_STYLE"], cp037("NULLS")) || binary.BigEndian.Uint16(a["RESULTS"]) != 1 || binary.BigEndian.Uint16(a["OUT_PARMS"]) != 1 || a["ROUTINEDEF"] != nil {
		t.Fatalf("external procedure columns: %x", a)
	}
	want := "BEGIN\tSET X = ' it''s /*Text*/ ' ; END "
	got := b["ROUTINEDEF"]
	if len(got) != len(want)*2 {
		t.Fatalf("SQL body length %d", len(got))
	}
	for i, c := range want {
		if rune(binary.BigEndian.Uint16(got[2*i:])) != c {
			t.Fatalf("SQL body differs at %d", i)
		}
	}
}

func TestSQLIndexPaddedSchema(t *testing.T) {
	keys := [][2][]byte{{cp037("QSYS      "), cp037("INSERT_TRIGGER")}, {cp037("QSYS"), cp037("UPDATE_TRIGGER")}}
	tree, err := SQLRoutineIndex(keys)
	if err != nil {
		t.Fatal(err)
	}
	keys[0][0] = cp037("QSYS")
	trimmed, err := SQLRoutineIndex(keys)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Changes != [4]uint32{1, 1} || !bytes.Equal(tree.Root, trimmed.Root) {
		t.Fatal("trailing blank changed schema prefix or key entries")
	}
	keys[1] = [2][]byte{cp037("QSYS "), cp037("INSERT_TRIGGER")}
	if _, err := SQLRoutineIndex(keys); err == nil {
		t.Fatal("accepted duplicate after SQL blank padding")
	}
}

func TestSQLTriggerAccessPathDuplicateTable(t *testing.T) {
	rows := [][][]byte{
		{cp037("QSYS  "), cp037("A")},
		{cp037("QSYS"), cp037("B")},
		{cp037("QSYS"), cp037("A")},
	}
	index, err := SQLTriggerAccessPath(rows, []bool{true, false})
	if err != nil {
		t.Fatal(err)
	}
	// The two triggers on table A carry different physical record numbers.
	var leaves []radixRecord
	for i, table := range []byte{0xc1, 0xc2, 0xc1} {
		key := []byte{0x55, 0xd8, 0xe2, 0xe8, 0xe2, 0x3f, 0xff, table, 0x3f, 0xff, 0, 0, 0, byte(i + 1)}
		leaves = append(leaves, radixRecord{key: key, data: key})
	}
	want, err := singleRadix4Block(leaves, 16*PageBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(index.Root, want) || index.Changes != [4]uint32{1, 1} || index.Longest != 14 {
		t.Fatal("secondary trigger index lost a table prefix or physical record number")
	}
	if _, err := SQLTriggerAccessPath(rows, []bool{true, true, false}); err == nil {
		t.Fatal("accepted a row missing a key column")
	}
}
