package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
)

// seedFolderRows initializes the ordered slots for a generated directory.
// Saved directories already supply these slots, including inactive entries.
func seedFolderRows(body []byte, offset int, children []storage.Reader, foldersOnly bool) error {
	type entry struct {
		name []byte
		kind byte
	}
	entries := make([]entry, len(children))
	for i, child := range children {
		if child == nil || child.Size() < pageSize || i >= (len(body)-offset)/256 {
			return fmt.Errorf("ibmi save: invalid generated folder child")
		}
		var h [0xa30]byte
		if _, err := star.ReadFullAt(child, h[:], 0); err != nil {
			return err
		}
		kind := binary.BigEndian.Uint16(h[34:])
		if kind != 0x1912 && (foldersOnly || kind != 0x190e) {
			return fmt.Errorf("ibmi save: invalid generated folder child type %#x", kind)
		}
		entries[i] = entry{bytes.Clone(h[0xa18:0xa24]), h[0x400]}
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.name, b.name) })
	for i, e := range entries {
		row := body[offset+256*i:]
		copy(row[16:], e.name)
		row[0x4c] = e.kind
	}
	return nil
}

// CreateFolder constructs a new RS540 top-level folder using the neutral
// folder save for its section and DIA property formats. Calendar identities
// and TOD values describe distinct events on a running installation.
func (e DocumentLibraryEntry) CreateFolder(p DocumentPlacement, name string, created, contentChanged, changedCalendar uint64, public uint16, children []storage.Reader) (storage.Reader, []int, error) {
	if e.Object.Type != 0x1912 || e.Parent != "" || len(children) > 4 || (public != 0x40 && public != 0x3f10) || p.ParentCalendar != documentRootCalendar {
		return nil, nil, fmt.Errorf("ibmi save: unsupported system folder geometry or authority")
	}
	n, err := documentName(name, 12)
	if err != nil {
		return nil, nil, err
	}
	h, err := e.documentHeader(p)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint32(h[0x400:]) != 0xc6c80400 || be.Uint32(h[0x43c:]) != 0xa00 {
		return nil, nil, fmt.Errorf("ibmi save: invalid folder section layout")
	}
	profile, err := newFilingProfile(h[0xc00:0xe00], p.Calendar, bytes.TrimRight(h[0x488:0x490], "\x40"), bytes.TrimRight(n, "\x40"), true)
	if err != nil {
		return nil, nil, err
	}
	body := make([]byte, 2*pageSize)
	copy(body, h[:0xc00])
	be.PutUint32(body[4:], 0x03800090)
	be.PutUint16(body[0x42:], 0x8000)
	be.PutUint16(body[0x4c:], public)
	be.PutUint64(body[0x50:], created)
	be.PutUint32(body[0xa4:], 1)
	clear(body[0xe8:0xf0])
	clear(body[0x3d0:0x3e0])
	be.PutUint32(body[0x204:], 0x00250081)
	be.PutUint32(body[0x208:], uint32(len(body)-512))
	capacity := max(2, (len(children)+1)/2*2)
	end := uint32(7 + capacity/2)
	be.PutUint32(body[0x238:], end-1)
	be.PutUint32(body[0x23c:], end)
	be.PutUint32(body[0x248:], 15)
	be.PutUint32(body[0x250:], 15)
	be.PutUint32(body[0x254:], end)
	clear(body[0x258:0x260])
	be.PutUint32(body[0x2b8:], 0x1c00)
	job, _ := documentName("QLPINSTALL", 10)
	user, _ := documentName("QSYS", 10)
	copy(body[0x36b:], job)
	copy(body[0x375:], user)
	be.PutUint32(body[0x394:], 0)
	be.PutUint32(body[0x3a4:], 0x25)
	be.PutUint32(body[0x3b8:], 0)
	if len(children) != 0 {
		be.PutUint32(body[0x394:], 1)
		be.PutUint32(body[0x3b8:], 1)
	}
	be.PutUint32(body[0x428:], uint32(capacity*256))
	be.PutUint32(body[0x42c:], uint32(len(children)))
	be.PutUint32(body[0x444:], uint32(len(profile)))
	be.PutUint64(body[0x480:], p.Calendar)
	rowChanged := p.Calendar
	if len(children) != 0 {
		rowChanged = changedCalendar
	}
	be.PutUint16(body[0x4c2:], uint16(rowChanged))
	be.PutUint64(body[0x516:], changedCalendar)
	copy(body[0x4da:0x4e0], body[0x516:0x51c])
	desc, _ := documentName(name, 44)
	copy(body[0x4e0:], desc)
	body[0x50c] = 0xc0
	be.PutUint64(body[0x524:], contentChanged)
	const epoch = uint64(0x4a2fec4c82000000)
	const minute = uint64(60 * 4096000000)
	be.PutUint64(body[0x550:], p.Filed-(p.Filed%minute+minute-epoch%minute)%minute)
	copy(body[0x660:], body[0x480:0x486])
	clear(body[0x6a0:0x6a4])
	if len(children) != 0 {
		be.PutUint32(body[0x6a0:], 0xffffffff)
	}
	be.PutUint64(body[0x7c0:], changedCalendar)
	for i := 0x800; i < 0xa00; i++ {
		body[i] = 0xff
	}
	clear(body[0x800 : 0x800+int(end)/8])
	if end%8 != 0 {
		body[0x800+end/8] >>= end % 8
	}
	copy(body[0xa18:], n)
	clear(body[0xa2c:0xa34])
	copy(body[0xc00:], profile)
	if err := seedFolderRows(body, 0xe00, children, false); err != nil {
		return nil, nil, err
	}
	tags, err := rebuildFolderRows(body, children, p.Address)
	if err != nil {
		return nil, nil, err
	}
	return &star.Bytes{Data: body}, append([]int{0x3f0, 0xa00}, tags...), nil
}
