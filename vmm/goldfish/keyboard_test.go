package goldfish

import "testing"

func TestGoldfishKeyboardReportsPowerKey(t *testing.T) {
	const powerKey = 116
	var asserted bool
	k := NewKeyboard(func(level bool) { asserted = level })
	if err := k.Write(0, 4, inputKeyPage); err != nil {
		t.Fatal(err)
	}
	mask, err := k.Read(8+powerKey/8, 1)
	if err != nil || mask&(1<<(powerKey%8)) == 0 {
		t.Fatalf("power key missing from capabilities: %#x, %v", mask, err)
	}
	if err := k.Key(powerKey, true); err != nil || asserted {
		t.Fatalf("key before probe completion: IRQ %v, %v", asserted, err)
	}
	if err := k.Write(0, 4, inputAxesPage); err != nil {
		t.Fatal(err)
	}
	if axes, err := k.Read(4, 4); err != nil || axes != 0 || !asserted {
		t.Fatalf("finished probe: axis bytes %d, IRQ %v, %v", axes, asserted, err)
	}
	if err := k.Key(powerKey, false); err != nil {
		t.Fatal(err)
	}
	for i, want := range [...]uint32{inputKey, powerKey, 1, inputKey, powerKey, 0} {
		got, err := k.Read(0, 4)
		if err != nil || got != want || asserted != (i < 5) {
			t.Fatalf("event word %d = %d, IRQ %v, %v; want %d", i, got, asserted, err, want)
		}
	}
}
