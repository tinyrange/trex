package ibmisave

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
)

// The V5R4 document root has a reserved LADN (1987-01-01, hundredth 1).
const documentRootCalendar uint64 = 0x07c3010100000001

// DocumentRoot constructs the generated system-ASP *ROOT folder. The folder
// save supplies the RS540 CH and FH section formats. The root has its own
// inline child directory and no parent or DIA profile.
func (e DocumentLibraryEntry) DocumentRoot(address, library, owner, created, filed, updated uint64, system string, children []storage.Reader) (storage.Reader, []int, error) {
	if e.Parent != "" || e.Object.Type != 0x1912 || e.Object.Release != 0x4100 || len(e.Object.Sections) != 1 ||
		address == 0 || library == 0 || owner == 0 || (address|library|owner)&segmentOffsetMask != 0 || address == library || address == owner ||
		len(children) > 256 {
		return nil, nil, fmt.Errorf("ibmi save: invalid system ASP document root")
	}
	node, err := documentName(system, 8)
	if err != nil {
		return nil, nil, err
	}
	s := e.Object.Sections[0]
	if s.Data == nil || s.Data.Size() < pageSize {
		return nil, nil, fmt.Errorf("ibmi save: missing folder template")
	}
	var src [0x550]byte
	if _, err := star.ReadFullAt(s.Data, src[:], 0); err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint32(src[0x200:]) != 0xc3c80200 || be.Uint32(src[0x400:]) != 0xc6c80400 ||
		be.Uint64(src[24:]) != s.Address+0x200 || be.Uint16(src[34:]) != 0x1912 || be.Uint16(src[0x420:]) != 256 {
		return nil, nil, fmt.Errorf("ibmi save: invalid root folder template")
	}
	const total = 0x11000
	const space = total - 0x200
	root := make([]byte, total)
	be.PutUint16(root, 1)
	be.PutUint16(root[2:], total/512)
	be.PutUint32(root[4:], 0x03800090)
	be.PutUint64(root[8:], address)
	be.PutUint64(root[16:], 1<<48)
	be.PutUint64(root[24:], address+0x200)
	be.PutUint32(root[32:], 0x810019e7)
	name, _ := documentName("ABBB000001", 30)
	copy(root[36:], name)
	be.PutUint16(root[0x42:], 0x8000)
	be.PutUint32(root[0x44:], space)
	be.PutUint32(root[0x48:], total/512)
	be.PutUint32(root[0x4c:], 0x3f100301)
	be.PutUint64(root[0x50:], created)
	be.PutUint64(root[0x58:], owner)
	be.PutUint64(root[0x68:], library)
	be.PutUint64(root[0x70:], address)
	copy(root[0x78:0x80], src[0x78:0x80])
	be.PutUint64(root[0x80:], updated)
	be.PutUint64(root[0xa0:], 0xff1c00000001)
	be.PutUint16(root[0xc8:], 0xe001)
	be.PutUint16(root[0xf0:], 1)

	// The CH describes storage in 512-byte units relative to its own start.
	copy(root[0x200:0x260], src[0x200:0x260])
	be.PutUint32(root[0x204:], 0x00250081)
	be.PutUint32(root[0x208:], space)
	for _, pos := range []int{0x238, 0x23c, 0x248, 0x250, 0x254} {
		n := uint32(space / 512)
		switch pos {
		case 0x238:
			n -= 2
		case 0x23c, 0x254:
			n--
		}
		be.PutUint32(root[pos:], n)
	}
	clear(root[0x258:0x260])
	copy(root[0x2a0:0x2c0], src[0x2a0:0x2c0])
	be.PutUint32(root[0x2b8:], space-512)
	copy(root[0x320:0x3c0], src[0x320:0x3c0])
	profile, _ := documentName("QDOC", 10)
	copy(root[0x36b:], profile)
	copy(root[0x375:], profile)
	be.PutUint64(root[0x321:], filed)
	be.PutUint64(root[0x398:], filed)
	be.PutUint32(root[0x3a4:], 0x25)
	be.PutUint64(root[0x3a8:], filed)
	be.PutUint64(root[0x3f8:], address+0x1900)

	// FH starts with the folder metadata and child descriptors. No third
	// descriptor is needed for the root, which cannot itself be filed.
	copy(root[0x400:0x438], src[0x400:0x438])
	be.PutUint32(root[0x414:], 0)
	be.PutUint32(root[0x424:], 0xa00)
	be.PutUint32(root[0x428:], 256*256)
	be.PutUint32(root[0x42c:], uint32(len(children)))
	copy(root[0x480:0x53c], src[0x480:0x53c])
	be.PutUint64(root[0x480:], documentRootCalendar)
	copy(root[0x488:], node)
	root[0x490] = 0x10
	be.PutUint32(root[0x4c0:], 1)
	copy(root[0x4da:0x4e0], root[0x480:0x486])
	desc, _ := documentName("*ROOT", 44)
	copy(root[0x4e0:], desc)
	root[0x50c] = 0xc0
	be.PutUint64(root[0x516:], documentRootCalendar)
	be.PutUint64(root[0x524:], filed)
	be.PutUint64(root[0x7c0:], documentRootCalendar)
	root[0x810] = 3
	for i := 0x811; i < 0xa00; i++ {
		root[i] = 0xff
	}

	if err := seedFolderRows(root, 0xc00, children, true); err != nil {
		return nil, nil, err
	}
	tags, err := rebuildFolderRows(root, children, address)
	if err != nil {
		return nil, nil, err
	}
	return &star.Bytes{Data: root}, append([]int{0x3f0}, tags...), nil
}
