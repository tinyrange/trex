package prep

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestDiskBootRAMPagesAndSaveBase(t *testing.T) {
	be := binary.BigEndian
	// The firmware prefix is followed by a bootexpand XCOFF text section.
	prefix := make([]byte, 1024+256)
	expand := 512
	h := prefix[expand:]
	be.PutUint16(h, 0x1df)
	be.PutUint16(h[2:], 1)
	copy(h[20:], ".text")
	be.PutUint32(h[40:], 128)
	be.PutUint32(h[132:], 0xbadfca11)
	be.PutUint32(h[140:], 256)
	copy(h[256:], []byte{0x1f, 0x9d, 0x8d})
	b := AIXBoot{prefix: prefix, expand: expand, text: expand + 128}
	fs := make([]byte, 3*ramPage)
	for i := range fs[ramPage : 2*ramPage] {
		fs[i+ramPage] = byte(i)
	}
	save, err := SaveBase([5][][]string{2: {{"rootvg", "hd4"}, {"rootvg", "hd2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if be.Uint32(save) != uint32(len(save)) || be.Uint32(save[12:]) != 2 || !bytes.Equal(save[24:], []byte("rootvg\x00hd4\x00\x00rootvg\x00hd2\x00\x01")) {
		t.Fatal("invalid savebase framing")
	}
	img, ipl, err := b.DiskImage(bytes.NewReader(fs), 1282, save)
	if err != nil {
		t.Fatal(err)
	}
	start := (be.Uint32(ipl[68:]) - 1282) * 512
	if !bytes.Equal(save, img[start:start+uint32(len(save))]) {
		t.Fatal("incorrect savebase location")
	}
	parsed, err := OpenAIXBoot(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	rd, err := RAMDisk(parsed.RAM)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(rd, 0, rd.Size()))
	if err != nil || !bytes.Equal(got, fs) {
		t.Fatal("RAM page contents", err)
	}
}
