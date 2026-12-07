package cc

import (
	"testing"

	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ethernet"
)

func TestEthernetControllerFollowsACPI(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend Backend
		arch    string
		pci     bool
	}{
		{"i386-legacy", Backend{}, "i386", false},
		{"i386-acpi", Backend{ACPI: true}, "i386", true},
		{"i386-pci-ide", Backend{PCIIDE: true}, "i386", true},
		{"i386-hpet", Backend{HPET: true}, "i386", true},
		{"x86_64", Backend{}, "x86_64", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.backend.pciEthernet(tc.arch); got != tc.pci {
				t.Fatalf("pciEthernet = %v, want %v", got, tc.pci)
			}
			m := vmm.Machine{Architecture: tc.arch, Memory: 64 << 20, Networks: []vmm.Network{{Kind: "ethernet", Switch: ethernet.NewSwitch(), MAC: [6]byte{2, 0, 0, 0, 0, 1}}}}
			for _, issue := range tc.backend.Validate(m) {
				if issue.Field == "networks" {
					t.Fatalf("network rejected: %s", issue.Message)
				}
			}
		})
	}
}
