package power

import "testing"

func TestPowerPC750ThermalThresholds(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202, MIPS: 100})
	c := m.CPUs[0]
	c.mtspr(thrm3, 100<<1|uint64(thermalEnable))
	const status = uint64(thermalSampled | thermalCrossed)
	c.mtspr(thrm1, 60<<23|uint64(thermalValid)|status)
	if val, _ := c.mfspr(thrm1); val&status != 0 {
		t.Fatalf("thermal status was writable: %#x", val)
	}
	m.tbOffset = 511
	if val, _ := c.mfspr(thrm1); val&status != 0 {
		t.Fatal("thermal result became valid before the sample interval")
	}
	m.tbOffset++
	if val, _ := c.mfspr(thrm1); val&status != uint64(thermalSampled) {
		t.Fatalf("temperature below the upper threshold produced %#x", val)
	}
	c.mtspr(thrm2, 60<<23|uint64(thermalValid|thermalBelow|thermalIRQ))
	checkpoint := m.Checkpoint()
	c.MSR |= MSREE
	c.WaitForInterrupt()
	stop, err := m.Run(1)
	if err != nil || stop.Kind != "interrupt" || c.PC != VecThermal || c.Waiting || m.TB() != 1024 {
		t.Fatalf("thermal wake: %v, err=%v, pc=%#x, time=%d", stop, err, c.PC, m.TB())
	}
	if val, _ := c.mfspr(thrm2); val&status != status {
		t.Fatalf("lower threshold crossing lost its sampled status after interrupt: %#x", val)
	}
	if err := m.Restore(checkpoint); err != nil {
		t.Fatal(err)
	}
	if val, _ := c.mfspr(thrm2); val&status != 0 {
		t.Fatalf("checkpoint restored a comparison made after it was taken: %#x", val)
	}
}
