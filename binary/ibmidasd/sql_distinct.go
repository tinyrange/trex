package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const rowIDWidth, rowIDAllocation = 40, 26

func rowIDSchema(statement, definer string) (string, error) {
	sql := strings.Join(strings.Fields(strings.ToUpper(statement)), " ")
	match := distinctRowID.FindStringSubmatch(sql)
	if match == nil || !ValidSQLSystemName(match[1]) || !ValidSQLSystemName(definer) {
		return "", fmt.Errorf("ibmi SQL: invalid ROWID type definition")
	}
	return match[1], nil
}

// SQLRowIDColumns returns the values inserted into SYSTYPES when QSQCCATV
// defines the ROWID distinct type. Absent columns receive SQL NULL.
func SQLRowIDColumns(statement, definer string, defined uint64) (map[string][]byte, error) {
	schema, err := rowIDSchema(statement, definer)
	if err != nil {
		return nil, err
	}
	integer := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	ts := sqlTimestamp(defined)
	return map[string][]byte{
		"TYPESCHEMA": cp037(schema), "TYPENAME": cp037("ROWID"), "DEFINER": cp037(definer),
		"SRCSCHEMA": cp037("QSYS2"), "SRCTYPE": cp037("VARCHAR"),
		"SYSTSCHEMA": cp037(fmt.Sprintf("%-10s", schema)), "SYSTNAME": cp037("ROWID     "), "METATYPE": cp037("S"),
		"LENGTH": integer(rowIDWidth), "CCSID": integer(65535), "STORAGE": integer(rowIDWidth + 2),
		"CHARLEN": integer(rowIDWidth), "CHARBYTE": integer(rowIDWidth), "ALLOCATE": integer(rowIDAllocation),
		"CRTTIME": ts[:], "IASPNUMBER": {0, 0},
	}, nil
}
