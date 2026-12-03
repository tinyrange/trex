package ibmidasd

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"testing"
)

func TestInitial4327NormalMap(t *testing.T) {
	// All 768 pages were read from the OS installation form, before the
	// restore. The final bitmap ends in a partially populated 64-bit word.
	r, err := NewNormalFreeSpaceMap(0xf6ee00, 768, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, 0, r.Size())); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != "d68e7c7f3d24b99287353d3fcae44ee2606fa9abc20534236acd01467f8c97d6" {
		t.Fatalf("normal map digest %s", got)
	}
	for _, geometry := range [][2]uint32{{0, 1}, {255, 1}, {0xf6ee00, 615}, {256, 4097}} {
		if _, err := NewNormalFreeSpaceMap(geometry[0], geometry[1], nil); err == nil {
			t.Errorf("accepted invalid geometry %v", geometry)
		}
	}
}

func TestNormalMapRangeSplits(t *testing.T) {
	// Leave frames 1..7 and 256..511 free. The singleton bitmap uses
	// bits 1..7, and the top level represents the other 256 frames.
	spans := []FrameRange{{8, 248}, {0, 1}}
	r, err := NewNormalFreeSpaceMap(512, 1, spans)
	if err != nil {
		t.Fatal(err)
	}
	if spans[0].First != 8 {
		t.Fatal("input ranges reordered")
	}
	data := make([]byte, PageBytes)
	if _, err := r.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	for i := 0xb0; i < 0xc8; i += 4 {
		if be.Uint32(data[i:]) != 1 {
			t.Errorf("small search position at %x = %d", i, be.Uint32(data[i:]))
		}
	}
	if be.Uint64(data[0x100:]) != 505 || be.Uint64(data[0x108:]) != 0xfe ||
		be.Uint64(data[0x198:]) != 1 || be.Uint64(data[0x1a0:]) != 2 {
		t.Fatal("unexpected free block counts or word bit order")
	}
	crossing, err := NewNormalFreeSpaceMap(256, 1, []FrameRange{{0, 7}, {10, 246}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crossing.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint32(data[0xb4:]) != 7 || be.Uint32(data[0xb8:]) != 255 {
		t.Fatal("lost three-frame free run across an eight-frame boundary")
	}
	for _, allocated := range [][]FrameRange{{{1, 4}, {3, 2}}, {{0, 0}}, {{511, 2}}, {{512, 1}}} {
		if _, err := NewNormalFreeSpaceMap(512, 1, allocated); err == nil {
			t.Errorf("accepted invalid ranges %v", allocated)
		}
	}
}

func TestPlaceNormalExtents(t *testing.T) {
	// The 8-frame request must preserve its alignment. The two small
	// requests can reuse the unaligned seven-frame prefix it leaves.
	used := []FrameRange{{16, 240}, {0, 1}}
	placed, err := PlaceNormalExtents(256, used, []uint32{3, 8, 4})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []FrameRange{{5, 3}, {8, 8}, {1, 4}} {
		if placed[i] != want {
			t.Fatalf("extent %d = %+v, want %+v", i, placed[i], want)
		}
	}
	if used[0].First != 16 {
		t.Fatal("reordered caller's ranges")
	}
	for _, sizes := range [][]uint32{{3, 8, 5}, {0}, {9}, {512}} {
		if r, err := PlaceNormalExtents(256, used, sizes); err == nil || r != nil {
			t.Fatalf("accepted unsupported or unplaceable %v", sizes)
		}
	}
}

func TestSmallExtentsAtAllocationBlockBoundary(t *testing.T) {
	// RS540 storage recovery reported B6005121 for a seven-frame
	// extent starting four frames before the boundary. A smaller
	// request can still use the four skipped frames.
	used := []FrameRange{{0, 252}}
	got, err := PlaceNormalExtents(512, used, []uint32{7, 4})
	if err != nil || len(got) != 2 || got[0] != (FrameRange{256, 7}) || got[1] != (FrameRange{252, 4}) {
		t.Fatalf("placed %v, error %v", got, err)
	}
	used = append(used, FrameRange{259, 253})
	if _, err := PlaceNormalExtents(512, used, []uint32{7}); err == nil {
		t.Fatal("combined free frames from adjacent blocks")
	}
	m, err := NewNormalFreeSpaceMap(512, 1, used)
	if err != nil {
		t.Fatal(err)
	}
	var hints [24]byte
	if _, err := m.ReadAt(hints[:], 0xb0); err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint32{252, 252, 252, 511, 511, 511} {
		if got := binary.BigEndian.Uint32(hints[4*i:]); got != want {
			t.Errorf("%d-frame hint = %d, want %d", i+2, got, want)
		}
	}
}
