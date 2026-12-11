package vmdk

import (
	"bytes"
	"compress/zlib"
	"io"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestStreamSparseGrainsAndFooter(t *testing.T) {
	// A descriptor, a sparse grain, a compressed grain, a single grain
	// table and its directory. The primary header defers the GD to the footer.
	image := make([]byte, 9*sector)
	copy(image, "KDMV")
	le.PutUint32(image[4:], 3)
	le.PutUint32(image[8:], 0x30001)
	le.PutUint64(image[12:], 4)
	le.PutUint64(image[20:], 2)
	le.PutUint64(image[28:], 1)
	le.PutUint64(image[36:], 1)
	le.PutUint32(image[44:], 128)
	le.PutUint64(image[56:], ^uint64(0))
	le.PutUint64(image[64:], 2)
	le.PutUint16(image[77:], 1)
	copy(image[sector:], "parentCID=ffffffff\n")
	grain := bytes.Repeat([]byte{0x6d}, 2*sector)
	var packed bytes.Buffer
	w := zlib.NewWriter(&packed)
	w.Write(grain)
	w.Close()
	le.PutUint64(image[2*sector:], 2)
	le.PutUint32(image[2*sector+8:], uint32(packed.Len()))
	copy(image[2*sector+12:], packed.Bytes())
	le.PutUint32(image[3*sector+4:], 2)
	le.PutUint32(image[4*sector:], 3)
	le.PutUint64(image[6*sector:], 1)
	le.PutUint32(image[6*sector+12:], 3)
	copy(image[7*sector:8*sector], image[:sector])
	le.PutUint64(image[7*sector+56:], 4)
	src := &starfile.Bytes{Data: image}
	r, err := Open(src)
	if err != nil {
		t.Fatal(err)
	}
	var got [3]byte
	if n, err := r.ReadAt(got[:], 2*sector-1); n != 3 || err != nil || got != [3]byte{0, 0x6d, 0x6d} {
		t.Fatalf("boundary read: %x, %d, %v", got, n, err)
	}
	if n, err := r.ReadAt(got[:], r.Size()-1); n != 1 || err != io.EOF {
		t.Fatalf("EOF: %d, %v", n, err)
	}
	image[2*sector] = 0
	if _, err := r.ReadAt(got[:], 2*sector); err == nil {
		t.Fatal("accepted misplaced compressed grain")
	}
	image[3*sector+4] = 90
	if _, err := Open(src); err == nil {
		t.Fatal("accepted out-of-range grain table entry")
	}
	image[3*sector+4] = 2
	image[sector+10] = '0'
	if _, err := Open(src); err == nil {
		t.Fatal("accepted dependent disk")
	}
	image[sector+10] = 'f'
	image[6*sector+12] = 0
	if _, err := Open(src); err == nil {
		t.Fatal("accepted absent footer marker")
	}
}
