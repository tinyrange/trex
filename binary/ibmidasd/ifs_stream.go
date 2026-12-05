package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/storage"
)

// IFSStreamPlacement names a newly created root-filesystem stream and its
// directory slot. Owner is the installed QSYS profile segment.
type IFSStreamPlacement struct {
	Name                             string
	Address, Slot, Filesystem, Owner uint64
	Created                          uint64
	FileNumber, Mode, CCSID          uint32
}

// NewIFSStream constructs the cold RS540 stream header and its UTF-16
// directory link. The payload is borrowed in place with page-zero padding.
func NewIFSStream(p IFSStreamPlacement, payload storage.Reader) ([]byte, storage.Reader, error) {
	if payload == nil || payload.Size() < 0 || payload.Size() > 0xfff000 ||
		p.Owner == 0 || p.Owner&0xffffff != 0 || p.CCSID == 0 ||
		p.Mode&^0o777 != 0 || strings.ContainsRune(p.Name, '/') {
		return nil, nil, fmt.Errorf("ibmi IFS: invalid cold stream")
	}
	link, err := ifsDirectoryLink(IFSDirectoryPlacement{Name: p.Name, Address: p.Address, Slot: p.Slot,
		Filesystem: p.Filesystem, FileNumber: p.FileNumber, Created: p.Created, Changed: p.Created,
		Modified: p.Created, Accessed: p.Created}, false)
	if err != nil {
		return nil, nil, err
	}
	dataSize := payload.Size()
	total := PageBytes + ((dataSize + PageBytes - 1) &^ (PageBytes - 1))
	be := binary.BigEndian
	be.PutUint16(link[0x4e:], 0x1e01)
	be.PutUint64(link[0x80:], uint64(dataSize))
	link[0x88], link[0xb4], link[0xc0] = 0x10, 0, 1
	be.PutUint32(link[0x9c:], 0x8000|p.Mode)
	be.PutUint32(link[0xcc:], p.CCSID)
	be.PutUint64(link[0xd0:], uint64(total-PageBytes))
	be.PutUint32(link[0xf0:], 0)
	be.PutUint32(link[0xf4:], 1)
	be.PutUint32(link[0xf8:], 0x88094000)
	clear(link[0x10e:0x118])

	header := make([]byte, PageBytes)
	be.PutUint16(header, 1)
	be.PutUint16(header[2:], uint16(total/512))
	be.PutUint32(header[4:], 0x039000b4)
	be.PutUint64(header[8:], p.Address)
	be.PutUint32(header[0x10:], 0x00010300)
	be.PutUint64(header[0x18:], 0x80200000ff000000)
	be.PutUint32(header[0x20:], 0x81001e01)
	copy(header[0x24:0x3a], link[8:0x1e])
	be.PutUint32(header[0x3a:], uint32(p.Filesystem>>32))
	be.PutUint32(header[0x3e:], p.FileNumber)
	be.PutUint32(header[0x48:], 32)
	be.PutUint16(header[0x4c:], 0x3810)
	be.PutUint16(header[0x4e:], 4)
	be.PutUint64(header[0x50:], p.Created)
	be.PutUint64(header[0x58:], p.Owner)
	be.PutUint64(header[0x70:], p.Address)
	be.PutUint16(header[0x78:], 0x0402)
	be.PutUint64(header[0x80:], p.Created)
	be.PutUint64(header[0xa0:], 0x0000ff1c00000001)
	header[0xc8] = 0xe0
	be.PutUint32(header[0xcc:], 4)
	be.PutUint64(header[0xd0:], 0x20<<32)
	be.PutUint64(header[0xe8:], p.Slot)
	be.PutUint16(header[0xf0:], 1)
	be.PutUint64(header[0x298:], uint64(dataSize))
	be.PutUint64(header[0x2a0:], uint64(dataSize))
	be.PutUint64(header[0x2a8:], uint64(total-PageBytes))
	be.PutUint64(header[0x2b0:], p.Created)
	be.PutUint32(header[0x2b8:], 4)
	header[0x2bc] = 0x40
	be.PutUint32(header[0x2e0:], 0x100)
	be.PutUint64(header[0x2e8:], 0xfff000)
	be.PutUint64(header[0x2f8:], 0xfff000)
	be.PutUint64(header[0x318:], 1)
	be.PutUint64(header[0x328:], 0x0001000000000001)
	be.PutUint64(header[0x368:], uint64(dataSize))
	be.PutUint16(header[0x370:], 0x0540)
	be.PutUint32(header[0x3d0:], 0x00020000)
	copy(header[0x3d4:], cp037("NN"))
	be.PutUint64(header[0x3f8:], 1)
	be.PutUint64(header[0x400:], p.Address)
	padding := total - PageBytes - dataSize
	image, err := storage.Compose(
		storage.Range{Source: bytes.NewReader(header), Length: PageBytes},
		storage.Range{Source: payload, Length: dataSize},
		storage.Range{Source: bytes.NewReader(make([]byte, padding)), Length: padding},
	)
	return link, image, err
}
