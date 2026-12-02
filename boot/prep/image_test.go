package prep

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestEmbeddedLoadExtent(t *testing.T) {
	media := make([]byte, 8192)
	media[510], media[511], media[450] = 0x55, 0xaa, 0x41
	binary.LittleEndian.PutUint32(media[454:], 4)
	binary.LittleEndian.PutUint32(media[2560:], 0x430)
	binary.LittleEndian.PutUint32(media[2564:], 1536)
	media[2048+0x430] = 0x7c
	for _, count := range []uint32{0, 3} {
		binary.LittleEndian.PutUint32(media[458:], count)
		b, err := Open(bytes.NewReader(media))
		if err != nil || b.Entry != 0x430 || b.Data.Size() != 1536 || b.StartLBA != 4 {
			t.Fatal(b, err)
		}
		var word [4]byte
		if _, err = b.Data.ReadAt(word[:], int64(b.Entry)); err != nil || word[0] != 0x7c {
			t.Fatal("entry word", word, err)
		}
	}
	binary.LittleEndian.PutUint32(media[458:], 2)
	if _, err := Open(bytes.NewReader(media)); err == nil {
		t.Fatal("short partition accepted")
	}
	binary.LittleEndian.PutUint32(media[458:], 0)
	binary.LittleEndian.PutUint32(media[2560:], 1536)
	if _, err := Open(bytes.NewReader(media)); err == nil {
		t.Fatal("entry outside image accepted")
	}
}

func TestInstalledIPLNormalAndServiceShareImage(t *testing.T) {
	media := make([]byte, 8192)
	be, le := binary.BigEndian, binary.LittleEndian
	le.PutUint16(media[510:], 0xaa55)
	be.PutUint32(media, 0xc9c2d4c1)
	be.PutUint32(media[48:], 4)
	be.PutUint32(media[52:], 6)
	for _, off := range []int{446, 462} {
		media[off+4] = 0x41
		le.PutUint32(media[off+8:], 4)
		le.PutUint32(media[off+12:], 3)
	}
	le.PutUint32(media[2560:], 0x430)
	le.PutUint32(media[2564:], 3072)
	image, err := Open(bytes.NewReader(media))
	if err != nil || image.Data.Size() != 3072 {
		t.Fatal(image, err)
	}
	be.PutUint32(media[48:], 6)
	if _, err = Open(bytes.NewReader(media)); err == nil {
		t.Fatal("borrowed extent from a different logical volume")
	}
}
