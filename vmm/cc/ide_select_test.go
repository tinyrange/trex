package cc

import (
	"testing"

	"github.com/tinyrange/trex/vmm"
	"j5.nz/cc/hypervisor"
)

func TestIDEAbsentDeviceProbePreservesMasterStatus(t *testing.T) {
	d := newIDE(vmm.Disk{}, vmm.CHSGeometry{}, func(uint32, bool) error { return nil })
	write := func(port uint16, value byte) {
		t.Helper()
		if err := d.io(hypervisor.X86Exit{Port: port, Size: 1, Write: true, Data: []byte{value}}); err != nil {
			t.Fatal(err)
		}
	}
	write(0x1f6, 0xb0)
	write(0x1f7, 0xa1)
	if d.status() != 0 {
		t.Fatal("absent unit answered IDENTIFY PACKET")
	}
	write(0x1f6, 0xe0)
	if d.status() != 0x50 {
		t.Fatalf("master status after probing absent unit: %#x", d.status())
	}
}
