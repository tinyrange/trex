package power

import "fmt"

// imacSDRAM returns the SPD EEPROMs for the two iMac SO-DIMM sockets.
// Each installed socket holds a single-rank, 64-bit, non-ECC PC66 module.
func imacSDRAM(memory int) ([2][256]byte, error) {
	var slots [2][256]byte
	if memory != 16<<20 && memory != 32<<20 && memory != 64<<20 && memory != 128<<20 {
		return slots, fmt.Errorf("power: Paddington iMac supports 16, 32, 64 or 128 MiB of RAM")
	}
	modules := 1
	if memory == 128<<20 {
		modules = 2
	}
	size := memory / modules
	for i := range modules {
		d := &slots[i]
		d[0], d[1], d[2] = 128, 8, 4 // Bytes populated, EEPROM size exponent, SDR SDRAM.
		d[3], d[4], d[5] = 12, 8, 1  // Row and column address bits, module ranks.
		switch size {
		case 16 << 20:
			d[3] = 11
		case 64 << 20:
			d[4] = 9
		}
		d[6], d[8] = 64, 1            // Data width, 3.3 V LVTTL.
		d[9], d[10] = 0xf0, 0x60      // 15 ns tCK, 6 ns tAC.
		d[12], d[13] = 0x80, 8        // Standard refresh with self-refresh, x8 chips.
		d[15], d[16] = 1, 0x8f        // Back-to-back column delay, burst lengths.
		d[17], d[18] = 4, 4           // Four internal banks, CAS latency 3.
		d[19], d[20], d[22] = 1, 1, 6 // Supported latencies and write options.
		d[27], d[28], d[29], d[30] = 20, 15, 20, 45
		d[31] = byte(size / (4 << 20))
		d[62] = 0x12
		for _, b := range d[:63] {
			d[63] += b
		}
	}
	return slots, nil
}
