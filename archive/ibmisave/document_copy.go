package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
)

// CopyShellDocument files a new shell document in the system distribution
// folder. The DIA profile and allocation directory swap their 512-byte
// slots. The copied text and attribute records retain the media payloads
// and receive section numbers in their new document.
func (e DocumentLibraryEntry) CopyShellDocument(p DocumentPlacement, created, changedCalendar uint64) (storage.Reader, []int, error) {
	src, tags, err := e.RestoreDocument(p)
	if err != nil {
		return nil, nil, err
	}
	if src.Size() != 3*pageSize || changedCalendar == 0 {
		return nil, nil, fmt.Errorf("ibmi save: unsupported shell copy size or date")
	}
	b := make([]byte, src.Size())
	if _, err := star.ReadFullAt(src, b, 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint32(b[0x424:]) != 0xa00 || be.Uint32(b[0x428:]) != 512 ||
		be.Uint32(b[0xe00:]) != 1 || be.Uint16(b[0x1000:]) != 0xe3d9 {
		return nil, nil, fmt.Errorf("ibmi save: unsupported shell document sections")
	}
	profile, err := newFilingProfile(b[0xc00:0xe00], p.Calendar, bytes.TrimRight(b[0x518:0x520], "\x40"), nil, false)
	if err != nil {
		return nil, nil, err
	}
	be.PutUint32(b[4:], 0x03800090)
	be.PutUint64(b[0x50:], created)
	be.PutUint16(b[0xd0:], uint16(created>>48))
	be.PutUint32(b[0x23c:], 6)
	job, _ := documentName("QLPINSTALL", 10)
	copy(b[0x36b:], job)
	be.PutUint32(b[0x424:], 0xc00)
	be.PutUint32(b[0x42c:], uint32(len(profile)))
	b[0x430] = 0x80
	b[0x529] &^= 1
	b[0x559] &^= 8
	be.PutUint16(b[0x572:], uint16(changedCalendar))
	copy(b[0x58a:0x590], b[0x510:0x516])
	be.PutUint64(b[0x5c6:], changedCalendar)
	be.PutUint64(b[0x5d4:], p.Filed)
	be.PutUint64(b[0x7d8:], changedCalendar)
	b[0x800] = 2
	copy(b[0xc00:0xe00], b[0xe00:0x1000])
	clear(b[0xe00:0x1000])
	copy(b[0xe00:], profile)

	original := be.Uint32(b[0x1002:])
	if original == 0 || be.Uint32(b[0xc3c:]) != original {
		return nil, nil, fmt.Errorf("ibmi save: unbound text section")
	}
	be.PutUint32(b[0xc3c:], 1)
	be.PutUint32(b[0x1002:], 1)
	for i, at := range []int{0x1400, 0x1600, 0x1a00} {
		entry := 0x123c + i*64
		old := original + uint32(i+1)
		if be.Uint16(b[at:]) != 0xc1d9 || be.Uint32(b[at+2:]) != old || be.Uint32(b[entry:]) != old {
			return nil, nil, fmt.Errorf("ibmi save: unbound shell attribute section")
		}
		be.PutUint32(b[entry:], uint32(i+2))
		be.PutUint32(b[at+2:], uint32(i+2))
	}
	return &star.Bytes{Data: b}, tags, nil
}
