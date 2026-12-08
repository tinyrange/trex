package uefi

import (
	"encoding/binary"
	"fmt"
)

const pciRootBridgeIOGUID = "{2F707EBB-4A1A-11D4-9A38-0090273FC14D}"

// InstallPCIRootBus publishes the EFI root bridge resource descriptor for the
// caller's enumerable bus range. The firmware's CPU owner handles PCI I/O.
func (f *Firmware) InstallPCIRootBus(first, last uint8) error {
	if last < first || f.pciRoot != 0 {
		return fmt.Errorf("uefi: invalid PCI root bus")
	}
	m := f.machine
	address := m.allocate(0, 4, 1, 0)
	if address == 0 {
		return fmt.Errorf("uefi: no memory for PCI root bridge")
	}
	stub := m.gate("PCIRoot.Unsupported")
	for offset := uint64(8); offset < 136; offset += 8 {
		m.u64(address+offset, stub)
	}
	m.u64(address+136, m.gate("PCIRoot.Configuration"))
	// ACPI QWord Address Space Descriptor for the bus number resource,
	// followed by the small End Tag descriptor.
	var descriptor [48]byte
	descriptor[0], descriptor[1], descriptor[3], descriptor[4] = 0x8a, 43, 2, 0x0c
	binary.LittleEndian.PutUint64(descriptor[14:], uint64(first))
	binary.LittleEndian.PutUint64(descriptor[22:], uint64(last))
	binary.LittleEndian.PutUint64(descriptor[38:], uint64(last)-uint64(first)+1)
	descriptor[46] = 0x79
	m.put(address+256, descriptor[:])
	m.protocols[address] = map[string]uint64{pciRootBridgeIOGUID: address}
	f.pciRoot = address
	return m.err
}
