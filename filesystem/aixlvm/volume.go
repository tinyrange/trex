// Package aixlvm builds the on-disk metadata of a single-PV AIX version 1
// volume group. Sector addresses use 512-byte units.
package aixlvm

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const (
	sector               = 512
	vgsaSectors          = 8
	vgdaSectors          = 562
	FirstPartitionSector = 1280
)

type Volume struct {
	Name          string
	MaxPartitions uint16
	// Physical partitions in logical order. Numbers start at one.
	Partitions          []uint16
	Paging, Relocatable bool
}

type Group struct {
	DiskSectors          uint32
	PartitionShift       uint16
	GroupID, PhysicalID  uint64
	Seconds, Nanoseconds uint32
	Volumes              []Volume
}

// Metadata returns sectors 1 through FirstPartitionSector-1. The IPL record
// in sector zero belongs to the platform boot image builder.
func Metadata(g Group) ([]byte, error) {
	if g.PartitionShift < 20 || g.PartitionShift > 30 || g.DiskSectors <= FirstPartitionSector+257 || g.GroupID == 0 || g.PhysicalID == 0 || g.Nanoseconds >= 1e9 || len(g.Volumes) == 0 || len(g.Volumes) > 255 {
		return nil, fmt.Errorf("aixlvm: invalid volume group geometry or identity")
	}
	const relocSectors = 256
	reloc := g.DiskSectors - 1 - relocSectors
	count := (reloc - FirstPartitionSector) >> (g.PartitionShift - 9)
	if count < 1 || count > 1016 {
		return nil, fmt.Errorf("aixlvm: %d physical partitions", count)
	}
	b := make([]byte, (FirstPartitionSector-1)*sector)
	at := func(lba int) []byte { return b[(lba-1)*sector : lba*sector] }
	be := binary.BigEndian
	stamp := uint64(g.Seconds)<<32 | uint64(g.Nanoseconds)
	be.PutUint64(at(2), stamp)
	be.PutUint64(at(2)[504:], stamp)
	for _, lba := range []int{8, 71} {
		copy(at(lba), "DEFECT")
	}
	const vgsa1, vgda1 = 128, 128 + vgsaSectors
	const vgsa2, vgda2 = vgda1 + vgdaSectors, vgda1 + vgdaSectors + vgsaSectors
	rec := at(7)
	copy(rec, "_LVM")
	be.PutUint64(rec[4:], g.GroupID)
	be.PutUint32(rec[20:], 2*(vgdaSectors+vgsaSectors))
	be.PutUint32(rec[24:], vgdaSectors)
	be.PutUint32(rec[28:], vgda1)
	be.PutUint32(rec[32:], vgda2)
	be.PutUint32(rec[36:], reloc)
	be.PutUint32(rec[40:], relocSectors)
	be.PutUint16(rec[44:], 1)
	be.PutUint16(rec[46:], g.PartitionShift)
	be.PutUint32(rec[48:], vgsaSectors)
	be.PutUint32(rec[52:], vgsa1)
	be.PutUint32(rec[56:], vgsa2)
	be.PutUint16(rec[60:], 1)
	copy(at(70), rec)
	for _, lba := range []int{vgsa1, vgsa2} {
		be.PutUint64(at(lba), stamp)
		be.PutUint64(at(lba + vgsaSectors - 1)[504:], stamp)
	}
	da := b[(vgda1-1)*sector : (vgda1-1+vgdaSectors)*sector]
	be.PutUint64(da, stamp)
	be.PutUint64(da[8:], g.GroupID)
	be.PutUint16(da[24:], uint16(len(g.Volumes)))
	be.PutUint16(da[26:], 256)
	be.PutUint16(da[28:], g.PartitionShift)
	be.PutUint16(da[30:], 1)
	be.PutUint16(da[32:], 2)
	be.PutUint16(da[34:], vgdaSectors)
	be.PutUint64(da[(vgdaSectors-1)*sector:], stamp)
	pv := da[17*sector:]
	be.PutUint64(pv, g.PhysicalID)
	be.PutUint16(pv[16:], uint16(count))
	pv[18] = 1
	be.PutUint32(pv[20:], FirstPartitionSector)
	be.PutUint16(pv[24:], 2)
	be.PutUint16(pv[26:], 1)
	names := make(map[string]bool)
	for i, lv := range g.Volumes {
		if lv.Name == "" || strings.ContainsAny(lv.Name, "/\x00") || len(lv.Name) >= 64 || names[lv.Name] || len(lv.Partitions) == 0 || len(lv.Partitions) > int(lv.MaxPartitions) {
			return nil, fmt.Errorf("aixlvm: invalid logical volume %q", lv.Name)
		}
		names[lv.Name] = true
		copy(da[(vgdaSectors-33)*sector+i*64:], lv.Name)
		desc := da[sector+i*32:]
		be.PutUint16(desc, uint16(i))
		be.PutUint16(desc[6:], lv.MaxPartitions)
		be.PutUint16(desc[8:], 0x0101)
		be.PutUint16(desc[10:], 2)
		be.PutUint16(desc[14:], uint16(len(lv.Partitions)))
		copy(desc[16:], []byte{1, 1, 2, 1})
		if lv.Paging {
			desc[17] = 2
		}
		if !lv.Relocatable {
			desc[19] = 2
		}
		for lp, pp := range lv.Partitions {
			if pp == 0 || uint32(pp) > count {
				return nil, fmt.Errorf("aixlvm: physical partition %d outside volume", pp)
			}
			p := pv[int(pp)*32:]
			if be.Uint16(p) != 0 {
				return nil, fmt.Errorf("aixlvm: physical partition %d allocated twice", pp)
			}
			be.PutUint16(p, uint16(i+1))
			be.PutUint16(p[6:], uint16(lp+1))
			be.PutUint16(p[8:], 1)
		}
	}
	copy(b[(vgda2-1)*sector:], da)
	return b, nil
}

// ControlBlock describes one logical volume at its first sector.
func ControlBlock(groupID uint64, minor, nparts uint16, name, kind, label string, stamp uint32) ([]byte, error) {
	if groupID == 0 || minor == 0 || nparts == 0 || len(name) > 31 || len(kind) > 31 || len(label) > 127 {
		return nil, fmt.Errorf("aixlvm: invalid volume control block")
	}
	b := make([]byte, 512)
	copy(b, "AIX LVCB")
	copy(b[10:], kind)
	copy(b[42:], fmt.Sprintf("%016x.%d", groupID, minor))
	copy(b[67:], name)
	date := time.Unix(int64(stamp), 0).UTC().Format("Mon Jan _2 15:04:05 2006\n")
	copy(b[131:], date)
	copy(b[161:], date)
	copy(b[191:], "000004D00")
	copy(b[201:], "ymc")
	if kind == "boot" {
		copy(b[201:], "nme")
	} else if kind == "paging" {
		b[203] = 'm'
	}
	b[205] = 'y'
	b[207] = 32
	binary.BigEndian.PutUint16(b[208:], nparts)
	binary.BigEndian.PutUint16(b[210:], 1)
	if label == "" {
		label = "None"
	}
	copy(b[212:], label)
	return b, nil
}
