package ibmisave

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestRS540LanguageRelocations(t *testing.T) {
	// Standard XCOFF32 file + two section headers, 32 bytes of .data,
	// two R_POS records and one external symbol defined in section two.
	const dataAt, relocAt, symbolAt = 100, 132, 152
	raw := make([]byte, symbolAt+18)
	be := binary.BigEndian
	be.PutUint16(raw, 0x01df)
	be.PutUint16(raw[2:], 2)
	be.PutUint32(raw[8:], symbolAt)
	be.PutUint32(raw[12:], 1)
	s := raw[60:]
	be.PutUint32(s[16:], 32)
	be.PutUint32(s[20:], dataAt)
	be.PutUint32(s[24:], relocAt)
	be.PutUint16(s[32:], 2)
	be.PutUint32(s[36:], 0x40)
	be.PutUint64(raw[dataAt:], 16)
	be.PutUint64(raw[dataAt+8:], 24)
	copy(raw[dataAt+16:], []byte("translation text"))
	for i := 0; i < 2; i++ {
		r := raw[relocAt+10*i:]
		be.PutUint32(r, uint32(8*i))
		be.PutUint16(r[8:], 0x3f00)
	}
	be.PutUint16(raw[symbolAt+12:], 2)
	raw[symbolAt+16] = 2
	const base = 0xffffffff53000100
	src := &starfile.Bytes{Data: raw}
	f, err := linkLanguageData(src, base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := starfile.ReadAll(f)
	if err != nil || len(got) != 32 || be.Uint64(got) != base+16 || be.Uint64(got[8:]) != base+24 || string(got[16:]) != "translation text" {
		t.Fatalf("linked data %x %v", got, err)
	}
	if _, err := linkLanguageData(src, math.MaxUint64-8); err == nil {
		t.Fatal("accepted load address overflow")
	}
	for label, change := range map[string]func([]byte){
		"undefined symbol":     func(b []byte) { b[symbolAt+13] = 0 },
		"symbol outside table": func(b []byte) { b[relocAt+7] = 1 },
		"relocation opcode":    func(b []byte) { b[relocAt+9] = 1 },
		"relocation width":     func(b []byte) { b[relocAt+8] = 31 },
		"overlap":              func(b []byte) { b[relocAt+13] = 0 },
		"addend outside data":  func(b []byte) { b[dataAt+7] = 32 },
	} {
		t.Run(label, func(t *testing.T) {
			b := bytes.Clone(raw)
			change(b)
			if _, err := linkLanguageData(&starfile.Bytes{Data: b}, base); err == nil {
				t.Fatal("malformed relocation accepted")
			}
		})
	}
}
