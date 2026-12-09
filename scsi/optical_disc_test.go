package scsi

import (
	"encoding/binary"
	"testing"
)

func TestOpticalDiscInformationFinalizedDVD(t *testing.T) {
	d, err := NewOptical(make(disc, 7*2048))
	if err != nil {
		t.Fatal(err)
	}
	c := []byte{0x51, 0, 0, 0, 0, 0, 0, 0, 48, 0}
	r, err := d.Execute(c)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != 0 || len(r.Data) != 34 || binary.BigEndian.Uint16(r.Data) != 32 || r.Data[2] != 0x0e || r.Data[3] != 1 || r.Data[4] != 1 || r.Data[5] != 1 || r.Data[6] != 1 || r.Data[7] != 0x20 {
		t.Fatalf("disc status/session: %x", r.Data)
	}
	for _, b := range r.Data[8:] {
		if b != 0 {
			t.Fatal("read-only DVD advertised writable/recording metadata")
		}
	}
	c[8] = 2
	r, _ = d.Execute(c)
	if len(r.Data) != 2 || binary.BigEndian.Uint16(r.Data) != 32 {
		t.Fatal("short allocation changed complete length")
	}
	c[1] = 1
	if r, _ = d.Execute(c); r.Status != 2 {
		t.Fatal("unsupported information type accepted")
	}
	d.Execute([]byte{0x1b, 0, 0, 0, 2, 0})
	c[1] = 0
	if r, _ = d.Execute(c); r.Status != 2 || r.Sense[12] != 0x3a {
		t.Fatal("disc information ignored ejected state")
	}
}

func TestOpticalCopyrightInformationMatchesMedium(t *testing.T) {
	media := make(disc, 2048)
	dvd, err := NewOptical(media)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := NewCDROM(media)
	if err != nil {
		t.Fatal(err)
	}
	query := []byte{0xad, 0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0}
	result, err := dvd.Execute(query)
	if err != nil || result.Status != 0 || len(result.Data) != 8 || result.Data[1] != 6 || result.Data[4] != 0 {
		t.Fatalf("DVD copyright response: %+v, %v", result, err)
	}
	result, err = cd.Execute(query)
	if err != nil || result.Status != 2 || result.Sense[12] != 0x30 || result.Sense[13] != 2 {
		t.Fatalf("CD copyright response: %+v, %v", result, err)
	}
	result, err = cd.Execute([]byte{0x46, 0, 0, 0, 0, 0, 0, 0, 8, 0})
	if err != nil || result.Status != 0 || len(result.Data) != 8 || result.Data[7] != 8 {
		t.Fatalf("CD profile response: %+v, %v", result, err)
	}
	result, err = cd.Execute([]byte{0xa4, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 0})
	if err != nil || result.Status != 2 || result.Sense[2] != 5 || result.Sense[12] != 0x20 {
		t.Fatalf("unsupported DVD region query on CD: %+v, %v", result, err)
	}
}
