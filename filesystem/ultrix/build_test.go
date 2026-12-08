package ultrix

import (
	"bytes"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestBuildDiskKeepsBootstrapAndSlices(t *testing.T) {
	root := &starfile.Bytes{Data: bytes.Repeat([]byte{0x5a}, 64*512)}
	boot := &starfile.Bytes{Data: bytes.Repeat([]byte{0xa5}, bootSize)}
	disk, err := BuildDisk(root, boot, 80)
	if err != nil {
		t.Fatal(err)
	}
	slices, err := Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	if slices[0].Blocks != 64 || slices[1].Start != 64 || slices[1].Blocks != 16 ||
		slices[2].Blocks != 80 || slices[2].Start != 0 {
		t.Fatalf("invalid partition geometry: %+v", slices)
	}
	b := make([]byte, 4)
	if _, err := disk.ReadAt(b, bootSize-2); err != nil || !bytes.Equal(b, []byte{0xa5, 0xa5, 0x5a, 0x5a}) {
		t.Fatalf("bootstrap/root boundary got %x, %v", b, err)
	}
	if _, err := slices[1].Data.ReadAt(b, 0); err != nil || !bytes.Equal(b, make([]byte, 4)) {
		t.Fatalf("swap isn't sparse zero storage: %x, %v", b, err)
	}
}
