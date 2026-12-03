package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSQLRoutineDependencies(t *testing.T) {
	declarations := []SQLRegistration{{Schema: "CAT", Statement: `CREATE FUNCTION F (ARG VARCHAR(10))
		RETURNS TABLE (C CHAR(1)) LANGUAGE SQL SPECIFIC F1 BEGIN
		DECLARE S CHAR(30) DEFAULT 'FROM FAKE, OTHER';
		/* CALL BAD(1) */ CALL SYS.P(TRIM(ARG), 'a,b');
		RETURN SELECT TRIM(C) FROM SESSION.T, U; END`}}
	rows, err := SQLRoutineDependencies(declarations)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("got %d dependencies", len(rows))
	}
	names := []string{"P", "TRIM", "TRIM", "T", "U"}
	schemas := []string{"SYS", "SYSIBM            ", "SYSIBM            ", "SESSION", "CAT               "}
	for i, row := range rows {
		if !bytes.Equal(row["BNAME"], cp037(names[i])) || !bytes.Equal(row["BSCHEMA"], cp037(schemas[i])) ||
			!bytes.Equal(row["SPECNAME"], cp037("F1")) || len(row["BTYPE"]) != 24 {
			t.Fatalf("dependency %d: %x", i, row)
		}
	}
	if binary.BigEndian.Uint16(rows[0]["NUMPARMS"]) != 2 || binary.BigEndian.Uint16(rows[1]["SIGNATURE"]) != 448 ||
		binary.BigEndian.Uint16(rows[2]["SIGNATURE"]) != 0xffff || rows[3]["NUMPARMS"] != nil {
		t.Fatalf("unexpected procedure arity, function signatures or table parameter count: %x", rows)
	}
}
