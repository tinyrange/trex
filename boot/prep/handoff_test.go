package prep

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func Test6015DiskHandoff(t *testing.T) {
	h, err := NewHandoff(64<<20, 0x10100, 0x400000, 0x23ee00, 0xe00000, "disk")
	if err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	r := h.Residual
	if be.Uint32(r) != uint32(len(r)) || be.Uint32(r[0xf8:]) != 0x10100 || be.Uint32(r[0x608:]) != 7 {
		t.Fatal("incorrect residual header or device count")
	}
	var page uint32
	for i := uint32(0); i < be.Uint32(r[0x200:]); i++ {
		extent := r[0x204+i*12:]
		if be.Uint32(extent[4:]) != page {
			t.Fatalf("non-contiguous extent at page %#x", page)
		}
		page += be.Uint32(extent[8:])
	}
	if page != 64<<8 {
		t.Fatalf("described %#x pages", page)
	}
	pic := r[0x60c+3*36:]
	res := r[0x2a0c+be.Uint32(pic[24:]) : 0x2a0c+be.Uint32(pic[28:])]
	if !bytes.Contains(res, []byte{9, 3, 32, 0, 0, 0xf0, 0xff, 0xff, 0xbf}) {
		t.Fatal("missing 8259 interrupt acknowledge address")
	}
	if !bytes.HasPrefix(h.NVRAM[0xf8:], []byte("fw-boot-device=/pci@80000000/pci1000,1@c,0/harddisk@0,0\x00")) {
		t.Fatal("wrong NVRAM boot path")
	}
	if _, err := NewHandoff(64<<20, 0x10100, 0x400000, 0x23ee00, 0x480000, "disk"); err == nil {
		t.Fatal("residual overlaps loader")
	}
}
