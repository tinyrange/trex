package ufs

import (
	"context"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestNeXTRootAndFastLink(t *testing.T) {
	be := binary.BigEndian
	fs := fixture(be)
	root := fs[32*512+2*128:]
	be.PutUint64(root[8:], 1024)
	be.PutUint16(fs[48*512+24+4:], 1000)
	link := fs[32*512+3*128:]
	be.PutUint16(link, 0xa1ff)
	be.PutUint32(link[100:], 1)
	copy(link[40:], "etc")
	const offset = 8 * 512
	disk := append(make([]byte, offset), fs...)
	copy(disk, "dlV3")
	be.PutUint32(disk[92:], 512)
	be.PutUint16(disk[112:], 2)
	disk[188] = 'b'
	be.PutUint32(disk[236:], 6)
	be.PutUint32(disk[240:], uint32(len(fs)/512))
	var sum uint32
	for i := 0; i < 558; i += 2 {
		sum += uint32(be.Uint16(disk[i:]))
	}
	be.PutUint16(disk[558:], uint16(sum+(sum>>16)))
	src := &starfile.Bytes{Data: disk}
	vol, err := Open(src, 10, 100)
	if err != nil {
		t.Fatal(err)
	}
	got, err := starfile.ReadAll(vol.Entries[1].Data)
	if err != nil || string(got) != "etc" || vol.Entries[1].Kind != "symlink" {
		t.Fatalf("inline symlink %q: %v", got, err)
	}
	be.PutUint64(disk[offset+32*512+3*128+8:], 61)
	if _, err := Open(src, 10, 100); err == nil {
		t.Fatal("accepted oversized inline link")
	}
	disk[558] ^= 1
	if _, err := nextRoot(src); err == nil {
		t.Fatal("accepted invalid checksum")
	}
}

func TestNeXTPCDiskBootAndRoot(t *testing.T) {
	template := make([]byte, 560)
	copy(template, "dlV3")
	template[188] = 'a'
	binary.BigEndian.PutUint16(template[558:], nextLabelChecksum(template))
	root := &starfile.Bytes{Data: make([]byte, 8192)}
	root.Data[0] = 42
	boot1 := make([]byte, 512)
	boot1[511] = 0xaa
	image, err := BuildNeXTPCDisk(root, template, boot1, []byte("boot"))
	if err != nil {
		t.Fatal(err)
	}
	for offset, want := range map[int64]string{511: "\xaa", 64 * 512: "boot", 192 * 512: "boot"} {
		got := make([]byte, len(want))
		if _, err := image.ReadAt(got, offset); err != nil || string(got) != want {
			t.Fatalf("boot bytes at %d: %q, %v", offset, got, err)
		}
	}
	part, err := nextRoot(starfile.NewReader("disk", image))
	if err != nil || part.Size() != root.Size() {
		t.Fatalf("invalid root: %v", err)
	}
	data, err := starfile.ReadAll(part)
	if err != nil || data[0] != 42 {
		t.Fatalf("root readback: %v", err)
	}
}

func TestNeXTBuildSuperblocks(t *testing.T) {
	image, err := Build(context.Background(), nil, BuildOptions{Layout: "nextstep", Size: 4 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{8192, 16384, (2 << 20) + 16384} {
		var superblock [224]byte
		if _, err := image.ReadAt(superblock[:], offset); err != nil {
			t.Fatal(err)
		}
		if superblock[209] != 1 || binary.BigEndian.Uint64(superblock[132:]) != 0 {
			t.Fatalf("NeXT superblock at %d: state=%d, spare fields=%x", offset,
				superblock[209], superblock[132:140])
		}
	}
}
