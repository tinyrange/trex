package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"golang.org/x/text/encoding/charmap"
)

// ReservePermanentOrdinals advances the normal and large segment cursors in
// the single-unit RS540 AsmPersistentDta range record. The other fields
// include an independent allocation counter. Callers retain those bytes.
func ReservePermanentOrdinals(initial []byte, ordinary, large uint64) ([]byte, error) {
	const limit = 1 << 38
	if len(initial) != 32 || initial[16] != 0x5a || initial[21] != 0x55 {
		return nil, fmt.Errorf("ibmi load unit: invalid permanent ordinal record")
	}
	be := binary.BigEndian
	if ordinary == 0 || ordinary >= limit || large >= limit || large%16 != 0 ||
		ordinary < be.Uint64(initial) || large < be.Uint64(initial[24:]) {
		return nil, fmt.Errorf("ibmi load unit: invalid permanent ordinal reservation")
	}
	data := bytes.Clone(initial)
	be.PutUint64(data, ordinary)
	data[18] = 1
	be.PutUint64(data[24:], large)
	return data, nil
}

// cp037 encodes format constants, all of which are representable in CP037.
func cp037(s string) []byte {
	b, _ := charmap.CodePage037.NewEncoder().Bytes([]byte(s))
	return b
}
