package ibmisave

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/tinyrange/trex/storage/star"
)

func TestRestoreExitRegistry(t *testing.T) {
	be := binary.BigEndian
	const source, library, owner = 0x71000000, 0x72000000, 0x73000000
	names := []string{"QUSEXRGOBJ", "QUSAVL0", "QUSEXP0", "QUSEPG0"}
	placements := map[string]uint64{}
	data := make([]byte, 2*pageSize)
	be.PutUint64(data, 0x0001001003c00090)
	be.PutUint64(data[8:], source)
	be.PutUint64(data[24:], source+pageSize)
	be.PutUint64(data[0x58:], owner)
	be.PutUint64(data[0x70:], source)
	be.PutUint16(data[34:], 0x1913)
	body := data[pageSize:]
	be.PutUint32(body, 0xd0)
	be.PutUint32(body[4:], 4)
	for i, n := range names {
		placements[n] = uint64(10+i) << 24
		be.PutUint64(body[0xd8+16*i:], source+(uint64(i)<<24)+0x1900)
	}
	o := Object{Name: names[0], Type: 0x1913, Release: 0x4100, TargetRelease: 0x4105, Sections: []Section{{Address: source, LogicalSize: uint32(len(data)), Data: &star.Bytes{Data: data}}}}
	restore := func() ([]byte, []int, error) {
		return o.RestoreExitRegistry(placements[o.Name], library, owner, 50, placements, nil)
	}
	restored, tags, err := restore()
	if err != nil || !slices.Equal(tags, []int{0x10d0, 0x10e0, 0x10f0, 0x1100}) {
		t.Fatal(tags, err)
	}
	for i, n := range names {
		if be.Uint64(restored[tags[i]+8:]) != placements[n]+0x1900 {
			t.Fatal(n)
		}
	}
	delete(placements, names[1])
	if _, _, err := restore(); err == nil {
		t.Fatal("accepted missing secondary space")
	}
}
