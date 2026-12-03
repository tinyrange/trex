package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"github.com/tinyrange/trex/storage"
)

// BindJournalSubject replaces the saved machine's attachment with the slot
// and ten-byte subject identifier allocated by the destination journal.
func BindJournalSubject(file storage.Reader, journal uint64, subject int) ([]byte, error) {
	if file == nil || file.Size() < PageBytes || file.Size() > 1<<24 || journal == 0 || journal&0xffffff != 0 || subject < 1 || subject > 49 {
		return nil, fmt.Errorf("ibmi save: invalid journal subject placement")
	}
	h := make([]byte, file.Size())
	_, err := readFullAt(file, h, 0)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	kind := be.Uint16(h[34:])
	if kind != 0x1901 && kind != 0x0b90 {
		return nil, fmt.Errorf("ibmi save: expected a physical file or member storage, found %#x", kind)
	}
	be.PutUint64(h[0x88:], journal+0x380+64*uint64(subject))
	be.PutUint64(h[0x98:], 0x0020000000000000|journal>>24)
	be.PutUint16(h[0xa0:], uint16(subject))
	return h, nil
}
