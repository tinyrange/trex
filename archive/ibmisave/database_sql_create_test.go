package ibmisave

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/binary/ibmidasd"
)

func TestSQLTriggerCatalogBounds(t *testing.T) {
	const clock = 0xb047a3944166b000
	space, err := catalogTriggerSpace(1<<24, 2<<24, 3<<24, clock, clock, "QSYS2", "SYSROUTINE", "QLPINSTALL", "QDBXESND", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	read := func(b []byte) ([]map[string][]byte, error) {
		return ibmidasd.SQLTriggerCatalog(b, "QSYS2", "SYSROUTINE", "SYSROUTINES")
	}
	rows, err := read(space)
	if err != nil || len(rows) != 3 {
		t.Fatalf("catalog returned %d rows, error %v", len(rows), err)
	}
	if textIdentifier(rows[1]["DBXTBTNAME"]) != "SYSROUTINES" || textIdentifier(rows[1]["DBXTBTSNAM"]) != "SYSROUTINE" {
		t.Fatal("lost distinction between SQL and system table names")
	}
	const first = pageSize + 0x2c0
	for _, tc := range []struct {
		name   string
		offset int
		value  uint32
	}{
		{"oversize directory", pageSize + 0x38, 0xffffffff},
		{"short trigger", first + 20, 32},
		{"name offset past trigger", first + 24, 0xffffffff},
		{"name past end of area", first + 0x1ec, 0xffffffff},
		{"duplicate ordinal", first + 0x440 + 0x68, 1},
		{"invalid creation date", first + 0x111, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(nil), space...)
			binary.BigEndian.PutUint32(b[tc.offset:], tc.value)
			if _, err := read(b); err == nil {
				t.Fatal("accepted invalid QDBFTDS")
			}
		})
	}
}
