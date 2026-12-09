package scsi

import (
	"encoding/binary"
	"testing"
)

func TestCDROMSpeedSelection(t *testing.T) {
	d, err := NewCDROM(make(disc, 2048))
	if err != nil {
		t.Fatal(err)
	}
	query := []byte{0x1a, 8, 0x2a, 0, 26, 0}
	command := []byte{0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, want := range []uint16{352, cdMaxReadSpeed} {
		requested := want
		if want == cdMaxReadSpeed {
			requested = 0xffff
		}
		binary.BigEndian.PutUint16(command[2:], requested)
		if result, err := d.Execute(command); err != nil || result.Status != 0 {
			t.Fatalf("SET CD SPEED(%d): %+v, %v", requested, result, err)
		}
		result, err := d.Execute(query)
		if err != nil || result.Status != 0 || len(result.Data) != 26 || binary.BigEndian.Uint16(result.Data[18:]) != want {
			t.Fatalf("CD speed response for %d: %+v, %v", requested, result, err)
		}
	}
}

func TestOpticalModeSenseParametersAndMasks(t *testing.T) {
	d, err := NewOptical(make(disc, 2048))
	if err != nil {
		t.Fatal(err)
	}
	run := func(c []byte) Result {
		t.Helper()
		r, e := d.Execute(c)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	c := []byte{0x5a, 8, 0x7f, 0, 0, 0, 0, 0x10, 0, 0}
	r := run(c)
	if r.Status != 0 || len(r.Data) != 42 || binary.BigEndian.Uint16(r.Data) != 40 || r.Data[3] != 0x80 || binary.BigEndian.Uint16(r.Data[6:8]) != 0 {
		t.Fatalf("mode10 header: %x", r.Data)
	}
	for at := 8; at < len(r.Data); {
		p := r.Data[at : at+2+int(r.Data[at+1])]
		for i, v := range p[2:] {
			want := byte(0)
			if p[0] == 1 && i == 0 {
				want = 0x80
			}
			if v != want {
				t.Fatal("unexpected changeable mode bits")
			}
		}
		at += len(p)
	}
	c[2] = 0x2a
	r = run(c)
	if r.Data[10] != 8 || r.Data[11] != 0 || r.Data[14] != 0x29 {
		t.Fatalf("capabilities advertise unimplemented media operations: %x", r.Data)
	}
	run([]byte{0x1e, 0, 0, 0, 1, 0})
	if run(c).Data[14] != 0x2b {
		t.Fatal("mechanical status lost actual prevent-removal state")
	}
	c[8] = 5
	c[7] = 0
	r = run(c)
	if len(r.Data) != 5 || binary.BigEndian.Uint16(r.Data) != 28 {
		t.Fatal("allocation limit changed complete parameter length")
	}
	r = run([]byte{0x1a, 8, 0x2a, 0, 255, 0})
	if len(r.Data) != 26 || r.Data[0] != 25 || r.Data[2] != 0x80 || r.Data[4] != 0x2a {
		t.Fatal("mode6 framing")
	}
	for _, page := range []byte{0xc0 | 0x2a, 0x1f} {
		c[2] = page
		if r = run(c); r.Status != 2 || r.Sense[2] != 5 {
			t.Fatal("unsupported saved values/page accepted")
		}
	}
}

func TestOpticalModeSelectRecovery(t *testing.T) {
	d, err := NewOptical(make(disc, 2048))
	if err != nil {
		t.Fatal(err)
	}
	cdb := []byte{0x55, 0x10, 0, 0, 0, 0, 0, 0, 20, 0}
	page := make([]byte, 20)
	page[8], page[9], page[10] = 1, 10, 0x80
	selectPage := func(cdb, data []byte) Result {
		t.Helper()
		r, e := d.ExecuteDataFrom(0, cdb, data)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	recovery := func(pc byte) byte {
		t.Helper()
		r, e := d.Execute([]byte{0x1a, 8, pc | 1, 0, 255, 0})
		if e != nil || r.Status != 0 {
			t.Fatal(r, e)
		}
		return r.Data[6]
	}
	if r := selectPage(cdb, page); r.Status != 0 || recovery(0) != 0x80 || recovery(0x80) != 0 || recovery(0x40) != 0x80 {
		t.Fatal("recovery setting/default/mask", r)
	}
	page[10] = 0
	bad := append(append([]byte{}, page...), 0x25, 0)
	cdb[8] = byte(len(bad))
	if r := selectPage(cdb, bad); r.Status != 2 || r.Sense[12] != 0x26 || recovery(0) != 0x80 {
		t.Fatal("invalid second page changed state", r)
	}
	if r := selectPage(cdb, page); r.Status != 2 || r.Sense[12] != 0x1a {
		t.Fatal("parameter list length", r)
	}
	six := []byte{0x15, 0x10, 0, 0, 16, 0}
	if r := selectPage(six, page[4:]); r.Status != 0 || recovery(0) != 0 {
		t.Fatal("six-byte mode select", r)
	}
	six[1] |= 1
	if r := selectPage(six, page[4:]); r.Status != 2 || r.Sense[12] != 0x39 {
		t.Fatal("saving unsupported parameters", r)
	}
}

func TestCDROMSelectableBlockLength(t *testing.T) {
	image := make(disc, 4096)
	image[512] = 0xb6
	d, err := NewCDROM(image)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := d.Execute([]byte{0x1a, 0, 0x3f, 0, 255, 0})
	if err != nil || mode.Data[3] != 8 || binary.BigEndian.Uint32(mode.Data[8:12]) != 2048 {
		t.Fatal("initial descriptor", mode, err)
	}
	params := append([]byte(nil), mode.Data[:12]...)
	params[0], params[2] = 0, 0
	binary.BigEndian.PutUint32(params[8:], 512)
	r, err := d.ExecuteDataFrom(0, []byte{0x15, 0x10, 0, 0, 12, 0}, params)
	if err != nil || r.Status != 0 {
		t.Fatal("mode select", r, err)
	}
	capacity, _ := d.Execute([]byte{0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	if binary.BigEndian.Uint32(capacity.Data) != 7 || binary.BigEndian.Uint32(capacity.Data[4:]) != 512 {
		t.Fatal("capacity", capacity)
	}
	read, err := d.Execute([]byte{0x08, 0, 0, 1, 1, 0})
	if err != nil || len(read.Data) != 512 || read.Data[0] != 0xb6 {
		t.Fatal("logical addressing", err)
	}
}
