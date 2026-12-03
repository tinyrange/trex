package ibmiimd

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/auto"
	starfile "github.com/tinyrange/trex/storage/star"
)

func TestProgramPayloadEnvelope(t *testing.T) {
	const programEnvelopeSize = 48
	frame := testFrame("0 11000001", 1)
	data := make([]byte, programEnvelopeSize)
	be := binary.BigEndian
	be.PutUint32(data[4:], 0x12345678)
	be.PutUint32(data[8:], 16)
	be.PutUint32(data[12:], programEnvelopeSize)
	be.PutUint32(data[16:], uint32(len(frame)))
	data = append(data, frame...)
	end := len(data)
	data = append(data, 0xad)
	src := bytes.NewReader(data)
	result, err := auto.Identify(src, auto.Options{})
	if err != nil || result.Format != "ibmi_program_payload" {
		t.Fatalf("identify program payload: %v, %v", result, err)
	}
	r, err := OpenProgramPayload(src, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := starfile.ReadAll(r)
	if err != nil || !bytes.Equal(got, []byte{0xc1}) {
		t.Fatalf("payload %x, err %v", got, err)
	}
	for name, off := range map[string]int{"frame length": 19, "stored size": 55, "termination": end - 1, "envelope offset": 15} {
		t.Run(name, func(t *testing.T) {
			buf := bytes.Clone(data)
			buf[off] ^= 1
			if _, err := OpenProgramPayload(bytes.NewReader(buf), 1); err == nil {
				t.Fatal("accepted malformed input")
			}
		})
	}
	short := append(bytes.Clone(data[:32]), data[48:]...)
	be.PutUint32(short[8:], 0)
	be.PutUint32(short[12:], 32)
	reader, err := OpenProgramPayload(bytes.NewReader(short), 1)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := starfile.ReadAll(reader); err != nil || !bytes.Equal(decoded, got) {
		t.Fatalf("auxiliary payload %x, err %v", decoded, err)
	}
	if _, err := OpenProgramPayload(src, 0); err == nil {
		t.Fatal("accepted an insufficient expansion budget")
	}
}
