package scsi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestOpticalReadCDMode1(t *testing.T) {
	media := make(disc, 2*cdDataBytes)
	for i := range media[cdDataBytes:] {
		media[cdDataBytes+i] = byte(i ^ (i >> 3))
	}
	device, err := NewCDROM(media)
	if err != nil {
		t.Fatal(err)
	}
	command := []byte{0xbe, 0, 0, 0, 0, 0, 0, 0, 1, 0xf8, 0, 0}
	read := func() Result {
		t.Helper()
		result, err := device.Execute(command)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := read()
	if first.Status != 0 || len(first.Data) != cdFrameBytes {
		t.Fatalf("full Mode 1 read returned status %02x and %d bytes", first.Status, len(first.Data))
	}
	if !bytes.Equal(first.Data[:16], []byte{0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 2, 0, 1}) {
		t.Fatalf("invalid sync or address: %x", first.Data[:16])
	}
	command[5] = 1
	result := read()
	if result.Status != 0 || len(result.Data) != cdFrameBytes {
		t.Fatalf("second Mode 1 read returned status %02x and %d bytes", result.Status, len(result.Data))
	}
	frame := result.Data
	if !bytes.Equal(frame[12:16], []byte{0, 2, 1, 1}) || !bytes.Equal(frame[16:cdDataEnd], media[cdDataBytes:]) {
		t.Fatal("raw sector does not contain the requested address and data")
	}
	var edc uint32
	for _, value := range frame[:cdDataEnd] {
		// The bitwise recurrence independently checks the table-driven EDC.
		for bit := 0; bit < 8; bit++ {
			feedback := (edc ^ uint32(value>>bit)) & 1
			edc >>= 1
			if feedback != 0 {
				edc ^= 0xd8018001
			}
		}
	}
	if binary.LittleEndian.Uint32(frame[cdDataEnd:]) != edc || !bytes.Equal(frame[cdDataEnd+4:cdParityP], make([]byte, 8)) {
		t.Fatal("invalid EDC or reserved field")
	}
	testCDParitySyndromes(t, frame[cdParityP:cdParityQ], frame[12:cdParityP], 86, 24, 2, 86)
	testCDParitySyndromes(t, frame[cdParityQ:], frame[12:cdParityQ], 52, 43, 86, 88)
	command[9] = 0x28
	selected := read()
	if selected.Status != 0 || !bytes.Equal(selected.Data[:4], frame[12:16]) || !bytes.Equal(selected.Data[4:], frame[cdDataEnd:]) {
		t.Fatal("header and parity-only selection changed the raw fields")
	}
	command[9] = 0x50
	selected = read()
	if selected.Status != 0 || !bytes.Equal(selected.Data, media[cdDataBytes:]) {
		t.Fatal("requesting the absent Mode 1 subheader changed the data extent")
	}
	command[1] = 0x10 // Expected Mode 2 Form 1 sector.
	if unsupported := read(); unsupported.Status != 2 || unsupported.Sense[12] != 0x64 {
		t.Fatal("mismatched track mode did not report illegal mode for this track")
	}
}

func testCDParitySyndromes(t *testing.T, parity, data []byte, rows, symbols, rowStride, symbolStride int) {
	t.Helper()
	// Embedded ECMA-130 codewords have roots at 1 and x in GF(256).
	for row := 0; row < rows; row++ {
		first, second := parity[row], parity[rows+row]
		var atOne, atX byte
		for symbol := 0; symbol < symbols+2; symbol++ {
			var value byte
			switch symbol {
			case symbols:
				value = first
			case symbols + 1:
				value = second
			default:
				index := (row/2*rowStride + row%2 + symbol*symbolStride) % len(data)
				value = data[index]
			}
			doubled := uint16(atX) << 1
			if doubled >= 0x100 {
				doubled ^= 0x11d
			}
			atOne ^= value
			atX = byte(doubled) ^ value
		}
		if atOne != 0 || atX != 0 {
			t.Fatalf("nonzero parity syndrome for row %d: %02x, %02x", row, atOne, atX)
		}
	}
}

func TestOpticalReadCDPhasedOffsets(t *testing.T) {
	device, err := NewCDROM(make(disc, 500*cdDataBytes))
	if err != nil {
		t.Fatal(err)
	}
	command := []byte{0xbe, 8, 0, 0, 0, 0, 0, 1, 0xf4, 0xf8, 0, 0}
	result, source, err := device.ExecutePhased(command)
	if err != nil || result.Status != 0 || source == nil || source.Size() != 500*cdFrameBytes {
		t.Fatalf("invalid phased READ CD: status %02x, source %v, error %v", result.Status, source, err)
	}
	buf := make([]byte, 19)
	start := int64(10*cdFrameBytes - 3)
	if got := device.ReadPhase(source, buf, start); got.Status != 0 {
		t.Fatalf("split-sector transfer failed with status %02x", got.Status)
	}
	if !bytes.Equal(buf[3:], []byte{0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 2, 0x10, 1}) {
		t.Fatalf("wrong frame at LBA 10: %x", buf)
	}
	if n, err := source.ReadAt(buf, source.Size()-3); n != 3 || !errors.Is(err, io.EOF) {
		t.Fatalf("tail read = %d, %v", n, err)
	}
}
