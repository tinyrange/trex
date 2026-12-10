package goldfish

import (
	"bytes"
	"io"
	"testing"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestGoldfishNANDFactoryAndOverlay(t *testing.T) {
	g := NANDGeometry{PageSize: 2048, SpareSize: 64, PagesPerBlock: 64}
	factory := &starfile.Bytes{Data: bytes.Repeat([]byte{0x5a}, 2112)}
	r, err := NANDImage(factory, 256<<10, g)
	if err != nil {
		t.Fatal(err)
	}
	readonly, err := block.NewFileDevice(r, block.FileDeviceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	writable, err := blockstar.NewOverlayDevice(readonly, r.Size(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	guest := make([]byte, 8192)
	n, err := NewNAND([]NANDBank{{"system", g, readonly}, {"userdata", g, writable}}, func(addr uint32, p []byte, write bool) error {
		if uint64(addr)+uint64(len(p)) > uint64(len(guest)) {
			return io.ErrShortBuffer
		}
		if write {
			copy(guest[addr:], p)
		} else {
			copy(p, guest[addr:])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	put := func(reg, value uint64) {
		t.Helper()
		if err := n.Write(reg, 4, value); err != nil {
			t.Fatal(err)
		}
	}
	check := func(reg, want uint64) {
		t.Helper()
		got, err := n.Read(reg, 4)
		if err != nil || got != want {
			t.Fatalf("register %#x = %#x, %v; want %#x", reg, got, err, want)
		}
	}
	check(nandVersion, 1)
	check(nandCount, 2)
	check(nandFlags, 1)
	check(nandPageSize, 2048)
	check(nandSpareSize, 64)
	check(nandEraseSize, 135168)
	check(nandSizeLow, 270336)
	put(nandData, 113)
	put(nandLength, 6)
	put(nandCommand, nandGetName)
	check(nandResult, 6)
	if got := string(guest[113:119]); got != "system" {
		t.Fatalf("bank name %q", got)
	}
	put(nandAddressLow, 2110)
	put(nandLength, 4)
	put(nandCommand, nandRead)
	check(nandResult, 4)
	if want := []byte{0x5a, 0x5a, 0xff, 0xff}; !bytes.Equal(guest[113:117], want) {
		t.Fatalf("factory boundary = %x", guest[113:117])
	}
	put(nandCommand, nandWrite)
	check(nandResult, 0)
	put(nandBank, 1)
	check(nandFlags, 0)
	copy(guest[113:], []byte{1, 2, 3, 4})
	put(nandCommand, nandWrite)
	check(nandResult, 4)
	guest[113] = 0
	put(nandCommand, nandRead)
	if !bytes.Equal(guest[113:117], []byte{1, 2, 3, 4}) {
		t.Fatalf("writable bank read back %x", guest[113:117])
	}
	put(nandAddressLow, 0)
	put(nandLength, 135168)
	put(nandCommand, nandErase)
	check(nandResult, 135168)
	put(nandAddressLow, 2110)
	put(nandLength, 4)
	put(nandCommand, nandRead)
	if !bytes.Equal(guest[113:117], []byte{255, 255, 255, 255}) {
		t.Fatalf("erased bank read back %x", guest[113:117])
	}
	put(nandBank, 0)
	put(nandCommand, nandRead)
	if !bytes.Equal(guest[113:117], []byte{0x5a, 0x5a, 0xff, 0xff}) {
		t.Fatalf("factory bank changed to %x", guest[113:117])
	}
	put(nandAddressHigh, 1)
	put(nandCommand, nandRead)
	check(nandResult, 0)
}
