package aixjfs

import "fmt"

// Journal creates an empty JFS v4 journal with a valid synchronization point.
func Journal(size int) ([]byte, error) {
	if size < 4*page || size%page != 0 || size > 64<<20 {
		return nil, fmt.Errorf("JFS: invalid journal size")
	}
	buf := make([]byte, size)
	n := size / page
	super := buf[page:]
	for i, w := range []uint32{0x87654321, 1, uint32(n), 1, 2*page + 40, 0} {
		be.PutUint32(super[i*4:], w)
	}
	for i := 2; i < n; i++ {
		p := buf[i*page : (i+1)*page]
		t := p[page-8:]
		seq := uint32(i - 2)
		if i == 2 {
			seq = uint32(n - 2)
		}
		be.PutUint32(p, seq)
		be.PutUint32(t, seq)
		eor := uint16(8)
		if i == 2 {
			eor = 40
			be.PutUint16(p[16:], 16)
			be.PutUint16(p[4:], 16)
		}
		be.PutUint16(p[6:], eor)
		be.PutUint16(t[6:], eor)
	}
	return buf, nil
}
