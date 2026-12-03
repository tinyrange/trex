package ibmisave

import (
	"encoding/binary"
	"fmt"
)

func catalogIndexFields(desc, fields []byte) ([]memberKeyField, map[int]bool, error) {
	be := binary.BigEndian
	keys := make([]memberKeyField, int(be.Uint16(desc[8:])))
	varying := make(map[int]bool)
	for i := range keys {
		k := desc[0x360+16*i:]
		n := int(be.Uint16(k[11:]))
		if n < 1 || n > len(fields)/32 {
			return nil, nil, fmt.Errorf("ibmi SQL index: invalid key ordinal")
		}
		field := fields[(n-1)*32:]
		key := memberKeyField{number: n, width: int(be.Uint16(field[2:])), offset: int(be.Uint16(field[6:])) - 1}
		switch {
		case be.Uint16(field) == 0 && k[13] == 0x40:
			key.integerCode = byte(key.width)
		case be.Uint16(field) == 4 && field[9] == 0x80:
			varying[n] = true
		case be.Uint16(field) != 4:
			return nil, nil, fmt.Errorf("ibmi SQL index: unsupported field")
		}
		keys[i] = key
	}
	return keys, varying, nil
}
