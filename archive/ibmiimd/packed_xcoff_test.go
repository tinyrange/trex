package ibmiimd

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tinyrange/trex/auto"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestPackedXCOFFLargeLanguageTable(t *testing.T) {
	const expanded = 1 + 130*254
	const header = 20 + 300
	frame := testFrame("0 01000001"+strings.Repeat("1 000000 11111110 1 0000001", 130), expanded)
	frame = bytes.TrimRight(frame, "\x00")
	be := binary.BigEndian
	be.PutUint32(frame[4:], uint32(len(frame)))
	data := make([]byte, header+16)
	be.PutUint16(data, 0x01df)
	be.PutUint16(data[2:], 2)
	be.PutUint16(data[16:], 300)
	be.PutUint32(data[header:], uint32(16+len(frame)))
	be.PutUint32(data[header+4:], expanded)
	data = append(data, frame...)
	source := &starfile.Bytes{Data: data}
	identified, err := auto.Identify(source, auto.Options{})
	if err != nil || identified.Format != "ibmi_packed_xcoff" {
		t.Fatalf("identify packed XCOFF: %v, %v", identified, err)
	}
	file, err := OpenPackedXCOFF(source, header+expanded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := starfile.ReadAll(file)
	if err != nil || len(got) != header+expanded || !bytes.Equal(got[:header], data[:header]) || !bytes.Equal(got[header:], bytes.Repeat([]byte{'A'}, expanded)) {
		t.Fatalf("reconstructed XCOFF: length %d, err %v", len(got), err)
	}
	if _, err := OpenPackedXCOFF(source, header+expanded-1); err == nil {
		t.Fatal("ignored expanded file budget")
	}
	if _, _, err := DecodeFrameWithInfo(frame); err == nil {
		t.Fatal("oversized ordinary LIC component frame accepted")
	}
	for name, change := range map[string]func([]byte){
		"frame size":    func(b []byte) { b[header+3] ^= 1 },
		"expanded size": func(b []byte) { b[header+7] ^= 1 },
		"reserved":      func(b []byte) { b[header+8] = 1 },
		"termination":   func(b []byte) { b[len(b)-1] = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			b := bytes.Clone(data)
			change(b)
			if _, err := OpenPackedXCOFF(&starfile.Bytes{Data: b}, header+expanded); err == nil {
				t.Fatal("accepted malformed envelope or stream")
			}
		})
	}
}
