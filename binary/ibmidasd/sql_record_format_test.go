package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestSQLRecordFormatBindings(t *testing.T) {
	const ddl = "CREATE TABLE QSYS2/T (A SMALLINT, B CHAR(4))"
	first, err := SQLRecordFormat(ddl, "T", 1<<24)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SQLRecordFormat(ddl, "T", 2<<24)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if be.Uint64(first[8:]) != 1<<24|0x1900 || be.Uint64(second[8:]) != 2<<24|0x1900 ||
		!bytes.Equal(first[:8], second[:8]) || !bytes.Equal(first[16:], second[16:]) ||
		be.Uint16(first[50:]) != 6 || be.Uint16(first[125:]) != 2 {
		t.Fatal("unexpected format binding, width or field count")
	}
	for _, parent := range []uint64{0, 1<<24 + 1} {
		if _, err := SQLRecordFormat(ddl, "T", parent); err == nil {
			t.Errorf("accepted parent %#x", parent)
		}
	}
	if _, err := SQLRecordFormat(ddl, "LONG_FORMAT", 1<<24); err == nil {
		t.Fatal("accepted overlength system name")
	}
}

func TestSQLNamedRecoveryKey(t *testing.T) {
	const ddl = "CREATE TABLE QRECOVERY/T (ID CHAR(22) FOR BIT DATA NOT NULL WITH DEFAULT, CONSTRAINT WORK_KEY PRIMARY KEY (ID))"
	body, key, err := CompileSQLRecordFormat(ddl, "T", 1<<24, 37, 0)
	if err != nil {
		t.Fatal(err)
	}
	field := body[127:]
	if key.Name != "WORK_KEY" || len(key.Fields) != 1 || key.Fields[0] != 1 {
		t.Fatalf("unexpected primary key %#v", key)
	}
	if body[16] != 0 || binary.BigEndian.Uint16(field[79:]) != 65535 || binary.BigEndian.Uint16(field[83:]) != 37 {
		t.Fatal("recovery format must distinguish binary data CCSID from the definition CCSID")
	}
}

func TestSQLRecordFields(t *testing.T) {
	ddl := "CREATE TABLE QSYS2/T ( NUMBER SMALLINT WITH DEFAULT 0 NOT NULL, N FOR COLUMN NAME VARCHAR(128) ALLOCATE(10), PRIMARY KEY (NUMBER))"
	fields, err := SQLRecordFields(ddl)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	one := fields[:be.Uint16(fields)]
	two := fields[len(one):]
	if be.Uint16(one[49:]) != 144 || one[39] != 0 || be.Uint16(one[29:]) != 2 || be.Uint16(one[31:]) != 4 ||
		!bytes.Equal(one[144:148], []byte{0, 4, 0, 0xf0}) || !bytes.Equal(one[148:], cp037("NUMBER")) {
		t.Fatalf("integer column %x", one)
	}
	if int(be.Uint16(two)) != len(two) || be.Uint16(two[22:]) != 0x8004 || two[39] != 0x88 ||
		be.Uint16(two[25:]) != 2 || be.Uint32(two[106:]) != 2 || be.Uint16(two[29:]) != 130 ||
		be.Uint16(two[75:]) != 10 || be.Uint16(two[79:]) != 37 || !bytes.Equal(two[2:12], cp037("NAME      ")) ||
		be.Uint16(two[53:]) != 145 || two[144] != cp037("N")[0] || two[len(two)-1] != two[144] {
		t.Fatalf("varying column %x", two)
	}
	for _, s := range []string{
		"X VARCHAR(65535)", "X CHAR(1), X INTEGER", "X INTEGER, Y FOR X INTEGER",
		"X SMALLINT(9)", "X CHAR(8) ALLOCATE(2)", "X VARCHAR(4) ALLOCATE(5)",
		"X INTEGER, PRIMARY KEY (X,X)", "X INTEGER, PRIMARY KEY (Y)", "X INTEGER, ", "X VARCHAR", "X BLOB(2M) ALLOCATE(999999)", "X DBCLOB(2M) CCSID 37", "X BLOB(4) FOR BIT DATA",
	} {
		if _, err := SQLRecordFields("CREATE TABLE QSYS2/T (" + s + ")"); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, err := SQLRecordFields(strings.TrimSuffix(ddl, ")")); err == nil {
		t.Fatal("accepted truncated key")
	}
}

func TestSQLExternalLocatorWidths(t *testing.T) {
	const ddl = "CREATE TABLE QSYS2/T (A VARCHAR(5) FOR BIT DATA, B BLOB(320000) ALLOCATE(116), C DBCLOB(2M) CCSID 13488, D TIMESTAMP, E BIGINT)"
	body, err := SQLRecordFormat(ddl, "T", 1<<24)
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	at := 127
	for _, col := range []struct{ typ, width, offset, ccsid, padding uint16 }{
		{0x8004, 7, 0, 65535, 0},
		{0x4004, 41, 7, 65535, 12},
		{0x4005, 32, 48, 13488, 3},
		{0x0d, 26, 80, 37, 0},
		{0, 8, 106, 0, 0},
	} {
		field := body[at:]
		if be.Uint16(field[22:]) != col.typ || be.Uint16(field[29:]) != col.width || be.Uint16(field[25:]) != col.offset ||
			be.Uint16(field[79:]) != col.ccsid || be.Uint16(field[104:]) != col.padding {
			t.Fatalf("unexpected field at %d: %x", at, field[:144])
		}
		at += int(be.Uint16(field))
	}
	if be.Uint16(body[50:]) != 114 || be.Uint16(body[44:]) != 0x41fa || be.Uint16(body[29:]) != 0 {
		t.Fatalf("unexpected mixed-CCSID large object format: %x", body[:52])
	}
}
