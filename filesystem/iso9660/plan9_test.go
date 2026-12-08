package iso9660

import (
	"encoding/binary"
	"testing"
)

func TestPlan9SystemUse(t *testing.T) {
	raw := make([]byte, 36)
	raw[32] = 2
	copy(raw[33:], "RC")
	copy(raw[18:25], []byte{105, 7, 1, 0, 0, 0, 0})
	raw = append(raw, 2, 'a', ':', 3, 's', 'y', 's', 3, 'a', 'd', 'm')
	if len(raw)&1 != 0 {
		raw = append(raw, 0)
	}
	raw = binary.LittleEndian.AppendUint32(raw, 0775)
	raw[0] = byte(len(raw))
	record, err := (&isoImage{plan9: true}).parseRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	if record.name != "/a:" || record.p9.owner != "sys" || record.p9.group != "adm" ||
		record.p9.mode != 0775 || record.p9.modified != 1120176000 {
		t.Fatalf("unexpected Plan 9 metadata: %+v / %+v", record, record.p9)
	}
	raw[36] = 255
	if _, err = (&isoImage{plan9: true}).parseRecord(raw); err == nil {
		t.Fatal("truncated name accepted")
	}
}
