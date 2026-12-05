package openbsd

import (
	"encoding/hex"
	"fmt"

	"github.com/tinyrange/trex/auto/adapter"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	labelOffset := int64(512)
	if err := starlark.UnpackArgs("openbsd_label", args, kwargs, "file", &value, "label_offset?", &labelOffset); err != nil {
		return nil, err
	}
	source, ok := value.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("openbsd label: expected file")
	}
	l, err := Open(source, labelOffset)
	if err != nil {
		return nil, err
	}
	values := make([]starlark.Value, len(l.Partitions))
	for i, p := range l.Partitions {
		var data starlark.Value = starlark.None
		if p.Data != nil {
			data = adapter.File(p.Data)
		}
		values[i] = starfile.NewRecord(starlark.StringDict{
			"index": starlark.MakeInt(p.Index), "name": starlark.String(p.Name),
			"start_sector": starlark.MakeUint64(p.Start), "sectors": starlark.MakeUint64(p.Sectors),
			"type": starlark.MakeUint(uint(p.Type)), "data": data,
			"block_size": starlark.MakeUint(uint(p.BlockSize)), "fragment_size": starlark.MakeUint(uint(p.FragmentSize)),
			"cylinders_per_group": starlark.MakeUint(uint(p.CylindersPerGroup)),
		})
	}
	return starfile.NewRecord(starlark.StringDict{
		"sector_size": starlark.MakeUint(uint(l.SectorSize)), "total_sectors": starlark.MakeUint64(l.Sectors),
		"bound_start": starlark.MakeUint64(l.BoundStart), "bound_end": starlark.MakeUint64(l.BoundEnd),
		"uid":       starlark.String(hex.EncodeToString(l.UID[:])),
		"type_name": starlark.String(l.TypeName), "pack_name": starlark.String(l.PackName),
		"partitions": starlark.NewList(values),
	}), nil
}

// BuildBuiltin returns disklabel bytes for filesystem.openbsd_disklabel.
func BuildBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var sectors, boundStart, boundEnd uint64
	var partitions *starlark.List
	uid := ""
	if err := starlark.UnpackArgs("openbsd_disklabel", args, kwargs, "sectors", &sectors, "bound_start", &boundStart, "bound_end", &boundEnd, "partitions", &partitions, "uid?", &uid); err != nil {
		return nil, err
	}
	var id [8]byte
	if uid != "" {
		raw, err := hex.DecodeString(uid)
		if err != nil || len(raw) != 8 {
			return nil, fmt.Errorf("openbsd_disklabel: uid must be 16 hex digits")
		}
		copy(id[:], raw)
	}
	var slots []Slot
	for i := 0; i < partitions.Len(); i++ {
		row, ok := partitions.Index(i).(starlark.Tuple)
		if !ok || len(row) != 4 {
			return nil, fmt.Errorf("openbsd_disklabel: partitions are (letter, start_sector, sectors, type) tuples")
		}
		var letter string
		var start, count uint64
		var kind int
		if err := starlark.UnpackPositionalArgs("partition", row, nil, 4, &letter, &start, &count, &kind); err != nil {
			return nil, err
		}
		if len(letter) != 1 || letter[0] < 'a' || letter[0] > 'p' || kind < 0 || kind > 255 {
			return nil, fmt.Errorf("openbsd_disklabel: invalid partition %q", letter)
		}
		slots = append(slots, Slot{Index: int(letter[0] - 'a'), Start: start, Sectors: count, Type: uint8(kind)})
	}
	label, err := Build(sectors, boundStart, boundEnd, id, slots)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(label), nil
}
