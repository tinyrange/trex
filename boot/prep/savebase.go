package prep

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// SaveBase encodes the five customized ODM classes consumed by restbase.
// Each row terminates in its low-order ordinal, starting again at each class.
// CuVPD's third field is a fixed 512-byte binary value.
func SaveBase(classes [5][][]string) ([]byte, error) {
	widths := [...]int{7, 7, 2, 3, 4}
	data := make([]byte, 24)
	for c, rows := range classes {
		binary.BigEndian.PutUint32(data[4+c*4:], uint32(len(rows)))
		for i, row := range rows {
			if len(row) != widths[c] {
				return nil, fmt.Errorf("savebase class %d row %d requires %d fields", c, i, widths[c])
			}
			for j, field := range row {
				if c == 3 && j == 2 {
					if len(field) != 512 {
						return nil, fmt.Errorf("savebase: invalid VPD size")
					}
					data = append(data, field...)
				} else {
					if strings.IndexByte(field, 0) >= 0 {
						return nil, fmt.Errorf("savebase: embedded NUL")
					}
					data = append(data, field...)
					data = append(data, 0)
				}
			}
			data = append(data, byte(i))
			if len(data) > 128<<10 {
				return nil, fmt.Errorf("savebase exceeds boot reserve")
			}
		}
	}
	binary.BigEndian.PutUint32(data, uint32(len(data)))
	return data, nil
}
