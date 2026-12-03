package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestOutputQueueConfiguration(t *testing.T) {
	name := cp037("QTEST")
	name = append(name, bytes.Repeat([]byte{0x40}, 30-len(name))...)
	attributes := make([]byte, 0x17a4)
	copy(attributes, []byte{0xff, 0x1c, 0x38, 0x10, 0xd5, 0xe8, 0, 0, 0xc6, 0xc4})
	copy(attributes[0x206:], cp037("QSYSOPR   *LIBL     "))
	for _, tc := range []struct{ order, writer, flags byte }{{0xc4, 0, 10}, {0xd6, 1, 11}} {
		attributes[9], attributes[0x205] = tc.order, tc.writer
		primary, space, err := OutputQueue(name, attributes, 1<<24, 2<<24, 3<<24, 4<<24, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if primary.Size() != 2*PageBytes || space.Size() != 2*PageBytes {
			t.Fatal("missing queue page")
		}
		page := make([]byte, PageBytes)
		if _, err = space.ReadAt(page, PageBytes); err != nil {
			t.Fatal(err)
		}
		if page[0x3d] != tc.writer || page[0x1b9] != tc.flags || !bytes.Equal(page[0x3df:0x3f3], attributes[0x206:0x21a]) || binary.BigEndian.Uint32(page[0x4c8:]) != 1 {
			t.Fatal("output queue attributes or spool sequence")
		}
	}
	if _, _, err := OutputQueue(name, attributes[:0x17a0], 1<<24, 2<<24, 3<<24, 4<<24, 0, 0); err == nil {
		t.Fatal("accepted truncated queue configuration")
	}
}
