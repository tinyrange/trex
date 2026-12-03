package uefi

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/filesystem/gpt"
	"github.com/tinyrange/trex/windows/guid"
)

func TestBootDiskPublishesSelectedLoadOption(t *testing.T) {
	m := machine(t, 0x14000000)
	m.opts.ImagePath = "\\EFI\\Boot\\BootX64.efi"
	d := BootDisk{partitions: []gpt.Partition{{Index: 1, StartLBA: 2048, EndLBA: 4095}}}
	if err := d.bootVariables(m); err != nil {
		t.Fatal(err)
	}
	id, _ := guid.Parse("{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}")
	for _, name := range []string{"BootOrder", "BootCurrent"} {
		v := m.variables[variableKey{name, id}]
		if !bytes.Equal(v.Data, []byte{0, 0}) || (v.Attributes&1 != 0) != (name == "BootOrder") {
			t.Fatalf("%s: %+v", name, v)
		}
	}
	v := m.variables[variableKey{"Boot0000", id}]
	if len(v.Data) < 6 || v.Attributes != 7 || binary.LittleEndian.Uint32(v.Data) != 1 {
		t.Fatal("missing active boot option")
	}
	n := int(binary.LittleEndian.Uint16(v.Data[4:]))
	file, _ := fileDevicePath(m.opts.ImagePath)
	path := d.ImageDevicePath()
	want := append(path[:len(path)-4], file...)
	if n != len(want) || !bytes.HasSuffix(v.Data, want) {
		t.Fatal("boot option does not name the ESP fallback file")
	}
}
