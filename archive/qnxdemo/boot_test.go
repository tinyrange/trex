package qnxdemo

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func testDisk(t *testing.T) []byte {
	t.Helper()
	disk := make([]byte, diskSize)
	area := disk[dataStart : dataStart+ramdiskStart]
	copy(area[2:], "DDDD")
	// The first token expands to AB. The other 255 entries are literals.
	table := []byte{0, 'A', 'B', 255, 129, 253}
	var stream bytes.Buffer
	emit(&stream, table, []byte{'X', 0, 'Y'})
	stream.Write([]byte{0, 0})
	end := headerSize + stream.Len()
	binary.LittleEndian.PutUint32(area[72:], 4)
	binary.LittleEndian.PutUint32(area[80:], uint32(end))
	binary.LittleEndian.PutUint32(area[104:], headerSize)
	binary.LittleEndian.PutUint32(area[108:], uint32(stream.Len()))
	copy(area[headerSize:], stream.Bytes())
	area[22] -= sum8(area[:end])
	transform(area)
	return disk
}

func TestBootEditInsideDictionaryToken(t *testing.T) {
	disk := testDisk(t)
	disk[dataStart-1] = 0x5a
	disk[dataStart+ramdiskStart] = 0xdc
	image, err := openBoot(bytes.NewReader(disk))
	if err != nil || string(image.plain) != "XABY" {
		t.Fatalf("decode: %v, %v", image, err)
	}
	if _, err := image.withBoot([]byte("too long")); err == nil {
		t.Fatal("accepted different loaded length")
	}
	edited, err := image.withBoot([]byte("XA!Y"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := openBoot(edited)
	if err != nil || string(got.plain) != "XA!Y" {
		t.Fatalf("edit round trip: %v, %v", got, err)
	}
	original, err := openBoot(bytes.NewReader(disk))
	if err != nil || string(original.plain) != "XABY" {
		t.Fatal("source changed")
	}
	for _, off := range []int64{dataStart - 1, dataStart + 512, dataStart + ramdiskStart} {
		var b [1]byte
		if _, err := edited.ReadAt(b[:], off); err != nil || b[0] != disk[off] {
			t.Fatalf("unmodified range at %x: %x %v", off, b, err)
		}
	}
	disk[dataStart+22] ^= 1
	if _, err := openBoot(bytes.NewReader(disk)); err == nil {
		t.Fatal("accepted corrupted envelope checksum")
	}
}

func TestDictionaryBounds(t *testing.T) {
	for _, tc := range []struct {
		name         string
		data         []byte
		count, limit int
	}{
		{"cycle", []byte{1, 1, 2, 0, 2, 255, 130, 252, 0}, 1, 100},
		{"expansion", []byte{0, 'A', 'B', 255, 129, 253, 0}, 1, 1},
		{"invalid run", []byte{255, 128, 255}, 1, 1},
		{"truncated", []byte{255, 128, 254}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readBlock(bytes.NewReader(tc.data), tc.count, tc.limit); err == nil {
				t.Fatal("invalid block accepted")
			}
		})
	}
}
