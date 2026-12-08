package vax

import (
	"math/big"
	"testing"
)

func TestEMODD(t *testing.T) {
	m := &Machine{RAM: make([]byte, 1024)}
	// EMODD R0,$0,R2,R4,R6.
	copy(m.RAM, []byte{0x74, 0x50, 0x00, 0x52, 0x54, 0x56})
	m.R[0], m.R[1] = packD(new(big.Float).SetFloat64(-2.5))
	m.R[2], m.R[3] = packD(new(big.Float).SetFloat64(1.5))
	if err := m.Step(); err != nil {
		t.Fatal(err)
	}
	fraction, _ := unpackD(m.R[6], m.R[7]).Float64()
	if int32(m.R[4]) != -3 || fraction != -0.75 || !m.N || m.Z || m.V || m.C {
		t.Fatalf("EMODD returned %d + %g with incorrect result or flags", int32(m.R[4]), fraction)
	}
}

func TestDFloatingArithmeticAndConversion(t *testing.T) {
	m := &Machine{RAM: make([]byte, 1024)}
	// DIVD2 R0,R2, MULD2 R4,R2, CVTDL R2,R8, CVTDF R0,R9,
	// CVTFD R9,R10, CMPD R0,R10.
	copy(m.RAM, []byte{
		0x66, 0x50, 0x52,
		0x64, 0x54, 0x52,
		0x6a, 0x52, 0x58,
		0x76, 0x50, 0x59,
		0x56, 0x59, 0x5a,
		0x71, 0x50, 0x5a,
	})
	m.R[0], m.R[1] = packD(new(big.Float).SetFloat64(2.5))
	m.R[2], m.R[3] = packD(new(big.Float).SetFloat64(-9))
	m.R[4], m.R[5] = packD(new(big.Float).SetFloat64(8))
	for range 6 {
		if err := m.Step(); err != nil {
			t.Fatal(err)
		}
	}
	if result := int32(m.R[8]); result != -28 {
		t.Fatalf("expected truncated product -28, got %d", result)
	}
	if !m.Z || m.N || m.V || m.C {
		t.Fatalf("D/F conversions lost an exactly representable value")
	}
}
