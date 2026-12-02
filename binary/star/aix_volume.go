package star

import (
	"fmt"

	"github.com/tinyrange/trex/filesystem/aixlvm"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// Each volume is (name, max_partitions, physical_partitions, paging, relocatable).
func aixVolumeMetadata(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var g aixlvm.Group
	var volumes *starlark.List
	if err := starlark.UnpackArgs("aix_volume_metadata", args, kwargs, "disk_sectors", &g.DiskSectors, "partition_shift", &g.PartitionShift, "group_id", &g.GroupID, "physical_id", &g.PhysicalID, "seconds", &g.Seconds, "nanoseconds", &g.Nanoseconds, "volumes", &volumes); err != nil {
		return nil, err
	}
	for i := 0; i < volumes.Len(); i++ {
		fields, ok := volumes.Index(i).(starlark.Tuple)
		if !ok {
			return nil, fmt.Errorf("volume %d: expected tuple", i)
		}
		var v aixlvm.Volume
		var parts *starlark.List
		if err := starlark.UnpackArgs("volume", fields, nil, "name", &v.Name, "max_partitions", &v.MaxPartitions, "partitions", &parts, "paging", &v.Paging, "relocatable", &v.Relocatable); err != nil {
			return nil, err
		}
		for j := 0; j < parts.Len(); j++ {
			var pp uint16
			if err := starlark.AsInt(parts.Index(j), &pp); err != nil {
				return nil, err
			}
			v.Partitions = append(v.Partitions, pp)
		}
		g.Volumes = append(g.Volumes, v)
	}
	data, err := aixlvm.Metadata(g)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: data}, nil
}

func aixControlBlock(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var vg uint64
	var minor, count uint16
	var name, kind, label string
	var stamp uint32
	if err := starlark.UnpackArgs("aix_lvcb", args, kwargs, "group_id", &vg, "minor", &minor, "partitions", &count, "name", &name, "kind", &kind, "label", &label, "timestamp", &stamp); err != nil {
		return nil, err
	}
	b, err := aixlvm.ControlBlock(vg, minor, count, name, kind, label, stamp)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: b}, nil
}
