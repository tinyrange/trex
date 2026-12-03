package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSQLTableFieldCatalog(t *testing.T) {
	const ddl = "CREATE TABLE QSYS2/EX (LONG_COLUMN_NAME FOR SHORT VARCHAR(60) WITH DEFAULT NULL, ID CHAR(22) FOR BIT DATA NOT NULL WITH DEFAULT, PRIMARY KEY(ID))"
	body, err := SQLRecordFormat(ddl, "EX", 1<<24)
	if err != nil {
		t.Fatal(err)
	}
	read := func(body []byte) ([]map[string][]byte, error) {
		return SQLTableFieldCatalog(body, "QSYS2", "EX", "EXAMPLE", "QSYS", "TB")
	}
	rows, err := read(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !bytes.Equal(rows[0]["DBILFL"], cp037("LONG_COLUMN_NAME")) || !bytes.Equal(rows[0]["DBILFI"], cp037("EXAMPLE")) || !bytes.Equal(rows[0]["DBIDFT"], cp037("NULL")) || !bytes.Equal(rows[1]["DBIITP"], cp037("H")) || binary.BigEndian.Uint32(rows[1]["DBICCC"]) != 65535 {
		t.Fatal("unexpected SQL catalog registration")
	}
	for _, off := range []int{39, 125, 127, 127 + 49, 127 + 53, 127 + 55, 127 + 67, 127 + 69} {
		bad := bytes.Clone(body)
		binary.BigEndian.PutUint16(bad[off:], 0xffff)
		if _, err := read(bad); err == nil {
			t.Errorf("accepted malformed offset or size at %d", off)
		}
	}
}

func TestDDSFieldPrecisionAndGraphicDefaults(t *testing.T) {
	for _, test := range []struct {
		kind, width, digits, ccsid uint16
		column                     string
		want                       []byte
	}{
		{1, 8, 15, 0, "DBINLN", []byte{0, 49}},
		{1, 8, 16, 0, "DBINLN", []byte{0, 52}},
		{0x8005, 22, 0, 1200, "DBIDFT", cp037("''")},
		{0x8005, 22, 0, 13488, "DBIDFT", cp037("N''")},
	} {
		field := make([]byte, 144)
		binary.BigEndian.PutUint16(field[22:], test.kind)
		binary.BigEndian.PutUint16(field[29:], test.width)
		binary.BigEndian.PutUint16(field[31:], test.digits)
		binary.BigEndian.PutUint16(field[79:], test.ccsid)
		row := map[string][]byte{}
		if err := sqlTableFieldValues(field, row); err != nil {
			t.Fatal(err)
		}
		if got := row[test.column]; !bytes.Equal(got, test.want) {
			t.Errorf("type %x, digits %d, CCSID %d: %s = %x, want %x", test.kind, test.digits, test.ccsid, test.column, got, test.want)
		}
	}
}
