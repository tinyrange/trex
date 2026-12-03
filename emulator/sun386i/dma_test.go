package sun386i

import "testing"

func Test82380ChannelSevenAddresses(t *testing.T) {
	m := Machine{}
	write := func(reg, v byte) {
		t.Helper()
		if !m.dmaAccess(reg, &v, true) {
			t.Fatalf("unmapped port %#x", reg)
		}
	}
	write(0x0c, 0)
	write(0x9e, 0x78)
	write(0x9e, 0x56)
	write(0x9f, 0x34)
	write(0x9f, 0x12)
	write(0xc7, 0xba)
	write(0xc7, 0xdc)
	write(0xd7, 0xfe)
	write(0x0c, 0)
	write(0xc6, 0x21)
	write(0xc6, 0x43)
	write(0x8a, 0x65)
	write(0xd6, 0x87)
	if got := m.dmaChannels[7]; got != (channelDMA{requester: 0x12345678, target: 0x87654321, count: 0xfedcba}) {
		t.Fatal(got)
	}
}
