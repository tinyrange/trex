package power

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSetCHRPVariablesPreservesOtherPartitions(t *testing.T) {
	nvram := make([]byte, 160)
	nvram[0], nvram[32], nvram[128] = 0x5f, 0x70, 0x7f
	binary.BigEndian.PutUint16(nvram[2:], 2)
	binary.BigEndian.PutUint16(nvram[34:], 6)
	binary.BigEndian.PutUint16(nvram[130:], 2)
	copy(nvram[36:], "common")
	copy(nvram[48:], "auto-boot?=true\x00boot-device=\x00")
	original := bytes.Clone(nvram)
	if err := setCHRPVariables(nvram, map[string]string{"boot-device": `cd:,\\:tbxi`, "boot-file": "Mac OS ROM"}); err != nil {
		t.Fatal(err)
	}
	prefix := []byte("auto-boot?=true\x00boot-device=cd:,\\\\:tbxi\x00boot-file=Mac OS ROM\x00\x00")
	if !bytes.HasPrefix(nvram[48:128], prefix) {
		t.Fatalf("unexpected common partition payload: %q", nvram[48:128])
	}
	if !bytes.Equal(nvram[:48], original[:48]) || !bytes.Equal(nvram[128:], original[128:]) {
		t.Fatal("update modified other NVRAM records")
	}
	if err := setCHRPVariables(nvram, map[string]string{"bad\x00": "name"}); err == nil {
		t.Fatal("accepted an invalid variable name")
	}
}
