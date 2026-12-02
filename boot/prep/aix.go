package prep

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

// AIXBoot holds the firmware loader, bootexpand and compressed kernel prefix
// from PReP BOS media. Offsets for the kernel and RAM filesystem are relative
// to bootexpand's XCOFF image.
type AIXBoot struct {
	prefix       []byte
	expand, text int
	RAM          storage.Reader
}

func OpenAIXBoot(src storage.Reader) (*AIXBoot, error) {
	if src.Size() < 1024 || src.Size() > 64<<20 {
		return nil, fmt.Errorf("AIX: invalid boot extent")
	}
	data := make([]byte, src.Size())
	if _, err := io.ReadFull(io.NewSectionReader(src, 0, src.Size()), data); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	for base := 512; base+512 <= len(data); base += 512 {
		h := data[base:]
		if be.Uint16(h) != 0x1df || be.Uint16(h[2:]) < 1 {
			continue
		}
		section := 20 + int(be.Uint16(h[16:]))
		if section+40 > len(h) || string(h[section:section+5]) != ".text" {
			continue
		}
		t := int64(be.Uint32(h[section+20:]))
		if t+40 > int64(len(h)) || be.Uint32(h[t+4:]) != 0xbadfca11 {
			continue
		}
		end := int64(be.Uint32(h[t+16:]))
		kernel := int64(be.Uint32(h[t+12:]))
		if kernel+3 > end || end > int64(len(h)) || !bytes.Equal(h[kernel:kernel+2], []byte{0x1f, 0x9d}) {
			continue
		}
		for pos := int(kernel + 3); pos+24 <= int(end); {
			delta := bytes.Index(h[pos:end], []byte{1, 2, 3, 4})
			if delta < 0 {
				break
			}
			pos += delta
			if int64(pos)+24 <= end {
				r := h[pos:]
				n := int(be.Uint16(r[4:]))
				length := int64(be.Uint32(r[12:]))
				if n > 0 && length >= int64(24+n*12) && length <= end-int64(pos) && end-int64(pos)-length < 4096 {
					return &AIXBoot{prefix: data[:base+pos], expand: base, text: base + int(t), RAM: bytes.NewReader(r[:length])}, nil
				}
			}
			pos++
		}
	}
	return nil, fmt.Errorf("AIX: missing bootexpand kernel or RAM disk")
}

// DiskImage replaces the installation RAM disk with a newly constructed
// filesystem and reserves 128 KiB for savebase's customized device data.
func (b *AIXBoot) DiskImage(fs storage.Reader, start uint32, save []byte) ([]byte, []byte, error) {
	const saveSpace = 128 << 10
	if fs.Size() <= 0 || fs.Size()%ramPage != 0 || fs.Size() > 64<<20 || len(save) > saveSpace {
		return nil, nil, fmt.Errorf("AIX: invalid RAM filesystem or savebase extent")
	}
	be := binary.BigEndian
	n := int(fs.Size() / ramPage)
	rd := make([]byte, 24+12*n)
	copy(rd, []byte{1, 2, 3, 4})
	be.PutUint16(rd[4:], uint16(n))
	be.PutUint16(rd[22:], uint16(n-1))
	var blk, zero [ramPage]byte
	for i := 0; i < n; i++ {
		if _, err := fs.ReadAt(blk[:], int64(i)*ramPage); err != nil {
			return nil, nil, err
		}
		p := rd[24+12*i:]
		be.PutUint32(p, uint32(len(rd)))
		be.PutUint16(p[4:], uint16(i-1))
		be.PutUint16(p[6:], uint16(i+1))
		if i == n-1 {
			be.PutUint16(p[6:], 0xffff)
		}
		if blk != zero {
			be.PutUint16(p[8:], ramPage)
			rd = append(rd, blk[:]...)
		}
	}
	be.PutUint32(rd[12:], uint32(len(rd)))
	be.PutUint32(rd[16:], uint32(len(rd)))
	end := int(storage.Align(int64(len(b.prefix)+len(rd)-b.expand), 4096))
	img := make([]byte, b.expand+end+saveSpace)
	if uint64(start)+uint64(len(img)/512) > 0xffffffff {
		return nil, nil, fmt.Errorf("AIX: boot extent exceeds address space")
	}
	copy(img, b.prefix)
	copy(img[len(b.prefix):], rd)
	copy(img[b.expand+end:], save)
	firstBase := start + uint32((b.expand+end)/512)
	t := img[b.text:]
	be.PutUint32(t[16:], uint32(end))
	be.PutUint32(t[20:], 2)
	be.PutUint32(t[24:], uint32(end))
	be.PutUint32(t[28:], uint32(end+saveSpace))
	be.PutUint32(t[32:], firstBase)
	binary.LittleEndian.PutUint32(img[516:], uint32(len(img)))
	ipl := make([]byte, 512)
	be.PutUint32(ipl, 0xc9c2d4c1)
	if start < 2 {
		return nil, nil, fmt.Errorf("AIX: boot image must follow LVCB")
	}
	for _, off := range []int{0, 64} {
		be.PutUint32(ipl[off+36:], uint32((len(img)-b.expand)/512))
		be.PutUint32(ipl[off+40:], uint32(b.text-b.expand)+be.Uint32(img[b.expand+36:]))
		be.PutUint32(ipl[off+44:], start-2)
		be.PutUint32(ipl[off+48:], start)
		be.PutUint32(ipl[off+52:], uint32(len(img)/512))
		ipl[off+60], ipl[off+61] = 1, 2
	}
	be.PutUint32(ipl[68:], firstBase)
	be.PutUint32(ipl[72:], firstBase)
	for i := 0; i < 2; i++ {
		p := ipl[446+16*i:]
		p[4] = 0x41
		binary.LittleEndian.PutUint32(p[8:], start)
		binary.LittleEndian.PutUint32(p[12:], uint32(b.expand/512))
	}
	ipl[446] = 0x80
	ipl[510], ipl[511] = 0x55, 0xaa
	return img, ipl, nil
}
