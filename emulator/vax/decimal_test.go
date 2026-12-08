package vax

import "testing"

func TestASHPRoundingAndADDP4(t *testing.T) {
	m := &Machine{RAM: make([]byte, 1024)}
	// ASHP $-1,$2,(R6),$5,$1,(R7), ADDP4 $1,(R8),$1,(R7).
	copy(m.RAM, []byte{0xf8, 0x8f, 0xff, 0x02, 0x66, 0x05, 0x01, 0x67, 0x20, 0x01, 0x68, 0x01, 0x67})
	m.R[6], m.R[7], m.R[8] = 64, 80, 96
	copy(m.RAM[64:], []byte{0x08, 0x5c})
	m.RAM[96] = 0x5d
	for _, want := range []byte{0x9c, 0x4c} {
		if err := m.Step(); err != nil {
			t.Fatal(err)
		}
		if got := m.RAM[80]; got != want || m.N || m.Z || m.V || m.C {
			t.Fatalf("packed result %#02x, want %#02x and clear flags", got, want)
		}
	}
}

func TestCVTLPAndEDITPCFloatingSign(t *testing.T) {
	for _, test := range []struct {
		value int32
		want  string
	}{
		{42, "         42"},
		{-42, "        -42"},
		{0, "           "},
	} {
		m := &Machine{RAM: make([]byte, 1024)}
		// CVTLP R6,$10,(R7), EDITPC $10,(R7),(R8),(R9).
		copy(m.RAM, []byte{0xf9, 0x56, 0x0a, 0x67, 0x38, 0x0a, 0x67, 0x68, 0x69})
		m.R[6], m.R[7], m.R[8], m.R[9] = uint32(test.value), 64, 80, 96
		copy(m.RAM[80:], []byte{0xaa, 0x01, 0x00}) // FLOAT 10, END_FLOAT, END
		for range 2 {
			if err := m.Step(); err != nil {
				t.Fatal(err)
			}
		}
		if result := string(m.RAM[96:107]); result != test.want {
			t.Errorf("formatted %d as %q, want %q", test.value, result, test.want)
		}
		if m.N != (test.value < 0) || m.Z != (test.value == 0) || m.V || !m.C ||
			m.R[0] != 10 || m.R[1] != 64 || m.R[3] != 82 || m.R[5] != 107 {
			t.Errorf("incorrect EDITPC final flags or registers for %d", test.value)
		}
	}
}
