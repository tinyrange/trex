package ibmidasd

import (
	"testing"
	"time"
)

func TestDocumentIdentity(t *testing.T) {
	for _, v := range []struct {
		calendar uint64
		name     string
	}{
		{0x07c3010100000001, "ABBB000001"},
		{0x07d5060508053063, "SHGL054899"},
		{0x07d5061c0d010e21, "SH6R011433"},
		{0x07d5060c0f291650, "SHPT412280"},
		{0x07db0c0a071e0025, "YPMK300037"},
		{0x07dc0c0a071e001f, "APMKF00031"},
		{0x07ea0b1e093a2b14, "ON8MH84320"},
		{0x07ea0c02001e0047, "OPCBF00071"},
		{0x07f40c0a071e001f, "YPMKF00031"},
		{0x07f50c0a071e001f, "APMKM00031"},
		{0x07f70c0a071e001d, "CPMKM00029"},
	} {
		c := v.calendar
		tm := time.Date(int(c>>48), time.Month(byte(c>>40)), int(byte(c>>32)), int(byte(c>>24)), int(byte(c>>16)), int(byte(c>>8)), int(byte(c))*10000000, time.UTC)
		tod := uint64(0x4a2fec4c82000000) + uint64(tm.UnixMicro())*4096
		name, calendar, err := DocumentIdentity(tod)
		if err != nil || name != v.name || calendar != c {
			t.Errorf("%s: got %q, %#x, %v", tm, name, calendar, err)
		}
	}
}
