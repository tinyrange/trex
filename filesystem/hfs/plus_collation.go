package hfs

import "cmp"

// comparePlusNames compares big-endian, decomposed UTF-16 catalog names.
func comparePlusNames(a, b []byte) int {
	for {
		var x, y uint16
		x, a = nextPlusCodeUnit(a)
		y, b = nextPlusCodeUnit(b)
		if x != y || x == 0 {
			return cmp.Compare(x, y)
		}
	}
}

func nextPlusCodeUnit(name []byte) (uint16, []byte) {
	for len(name) >= 2 {
		unit := be.Uint16(name)
		name = name[2:]
		if folded, ok := hfsPlusCaseFold[unit]; ok {
			unit = folded
		}
		if unit != 0 {
			return unit, name
		}
	}
	return 0, nil
}
