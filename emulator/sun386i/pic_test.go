package sun386i

import "testing"

func Test82380VectorSetupAndICW2Readback(t *testing.T) {
	m := Machine{}
	const base = 0xb0000000
	write := func(port byte, data byte) {
		t.Helper()
		if err := m.Write(base+uint64(port), 1, uint64(data)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(port byte) byte {
		t.Helper()
		value, err := m.Read(base+uint64(port), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		return byte(value)
	}
	write(0xa9, 0x51)
	write(0xa0, 0x13)
	write(0xa1, 0x38)
	write(0xa1, 2)
	write(0xa1, 0xfd)
	if read(0x30) != 4 || read(0xa1) != 0xfd || read(0xa9) != 0x51 || read(0xa2) != 0x38 || read(0x30) != 0 {
		t.Fatal("bank initialization, vector or ICW2 request")
	}
}

func Test82380CascadedDMACompletion(t *testing.T) {
	m := Machine{}
	a, b, c := &m.interrupts[0], &m.interrupts[1], &m.interrupts[2]
	a.mask = 4
	c.vector[0] = 0x50
	c.signal(0, true)
	if _, ok := m.acknowledge(); ok {
		t.Fatal("masked cascade")
	}
	a.mask = 0
	if v, ok := m.acknowledge(); !ok || v != 0x50 || a.service != 4 || b.service != 4 || c.service != 1 {
		t.Fatal("bad cascaded acknowledge", v, ok)
	}
	for _, p := range m.interrupts {
		if p.service == 0 {
			t.Fatal("missing in-service bit")
		}
	}
	a.write(0, 0x20)
	b.write(0, 0x20)
	c.write(0, 0x20)
	c.signal(0, true)
	if _, ok := m.acknowledge(); ok {
		t.Fatal("edge held high generated a second interrupt")
	}
	c.signal(0, false)
	c.signal(0, true)
	if _, ok := m.acknowledge(); !ok {
		t.Fatal("second edge lost")
	}
}
