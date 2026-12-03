package ibmisave

import (
	"regexp"
)

// SQL CHECK members have a separate type-0020 segment. Each block projects
// the record number and referenced fields into a compact expression buffer,
// then evaluates a postfix predicate over this buffer.
type checkColumn struct {
	number, ordinal uint32
	inline          uint16
	varyingColumn
}

type sqlCheck struct {
	lengthColumn *checkColumn // LENGTH operand precedes the record number in the projection.
	locators     int
	columns      []checkColumn
	literals     [][]byte
	comparison   string
	nullMap      bool // The source record has a null map, including for a non-null projection.
	name         []byte
	stamp        uint64
}

var (
	checkNotNull = regexp.MustCompile(`^([A-Z][A-Z0-9_]*) IS NOT NULL(?: AND ([A-Z][A-Z0-9_]*) IS NOT NULL)?$`)
	checkIn      = regexp.MustCompile(`^([A-Z][A-Z0-9_]*) IN \( '([A-Z0-9]+)' , '([A-Z0-9]+)' \)$`)
	checkOrNull  = regexp.MustCompile(`^([A-Z][A-Z0-9_]*) = '([A-Z0-9]+)' OR ([A-Z][A-Z0-9_]*) IS NULL$`)
)

func (c *sqlCheck) hiddenColumns() int {
	if c.lengthColumn != nil {
		return 2
	}
	return 0
}
