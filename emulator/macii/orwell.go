package macii

const orwellChunk = 4 << 20

// Orwell decodes the Quadra DRAM banks. Six consecutive longword registers
// each carry one bit of a bank's exclusive end address in 4 MiB units.
// Firmware latches the bounds after programming the comparators.
type orwell struct {
	pending [3]byte
	end     [3]uint64
}

func (o *orwell) reset() {
	*o = orwell{pending: [3]byte{1, 1, 1}, end: [3]uint64{orwellChunk, orwellChunk, orwellChunk}}
}

func (o *orwell) read(offset uint64, dst []byte) {
	for i := range dst {
		address := offset + uint64(i)
		dst[i] = 0xff
		if address < 18*4 {
			dst[i] = 0
			if address&3 == 3 {
				word := address >> 2
				dst[i] = o.pending[word/6] >> (word % 6) & 1
			}
		}
	}
}

func (o *orwell) write(offset uint64, src []byte) {
	for i, val := range src {
		address := offset + uint64(i)
		switch {
		case address < 18*4 && address&3 == 3:
			word := address >> 2
			bit := word % 6
			o.pending[word/6] = o.pending[word/6]&^(1<<bit) | (val&1)<<bit
		case address == 0xa0:
			for bank, limit := range o.pending {
				o.end[bank] = uint64(limit) * orwellChunk
			}
		}
	}
}
