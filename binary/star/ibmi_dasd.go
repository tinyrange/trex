package star

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/tinyrange/trex/archive/ibmiimd"
	binaryapi "github.com/tinyrange/trex/binary"
	"github.com/tinyrange/trex/binary/ibmidasd"
	"github.com/tinyrange/trex/binary/issi"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	starjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
)

func ibmiDASDIndexBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source, rangesValue starlark.Value
	format := "virtual"
	maximum := int64(1 << 20)
	if err := starlark.UnpackArgs("ibmi_dasd_index", args, kwargs, "source", &source, "ranges", &rangesValue, "maximum_pages?", &maximum, "format?", &format); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	iterable, ok := rangesValue.(starlark.Iterable)
	if !ok {
		return nil, fmt.Errorf("ibmi_dasd_index: ranges must be (offset,size) pairs")
	}
	iter := iterable.Iterate()
	defer iter.Done()
	var ranges []ibmidasd.Range
	var item starlark.Value
	for iter.Next(&item) {
		pair, ok := item.(starlark.Indexable)
		if !ok || pair.Len() != 2 {
			return nil, fmt.Errorf("ibmi_dasd_index: invalid range pair")
		}
		var r ibmidasd.Range
		if err := starlark.AsInt(pair.Index(0), &r.Offset); err != nil {
			return nil, err
		}
		if err := starlark.AsInt(pair.Index(1), &r.Size); err != nil {
			return nil, err
		}
		ranges = append(ranges, r)
		if len(ranges) > 65536 {
			return nil, fmt.Errorf("ibmi_dasd_index: range budget")
		}
	}
	openIndex := ibmidasd.Open
	switch format {
	case "virtual":
	case "af520":
		openIndex = ibmidasd.OpenAF
	default:
		return nil, fmt.Errorf("ibmi_dasd_index: unsupported format %q", format)
	}
	idx, err := openIndex(view, ranges, maximum)
	if err != nil {
		return nil, err
	}
	matches := starlark.NewBuiltin("matches", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var value starlark.Value
		if err := starlark.UnpackArgs("matches", args, kwargs, "address", &value); err != nil {
			return nil, err
		}
		var address uint64
		if err := starlark.AsInt(value, &address); err != nil {
			return nil, err
		}
		var records []starlark.Value
		if len(idx.Pages[address]) > 1024 {
			return nil, fmt.Errorf("ibmi dasd: match budget")
		}
		for _, offset := range idx.Pages[address] {
			data, err := idx.Page(offset)
			if err != nil {
				return nil, err
			}
			raw, err := idx.Headers(offset)
			if err != nil {
				return nil, err
			}
			tags := issi.PointerTags(&raw)
			record := starlark.StringDict{
				"offset": starlark.MakeInt64(offset), "address": starlark.MakeUint64(address),
				"data":         starfile.NewReader("page", data),
				"headers":      starfile.NewReader("headers", bytes.NewReader(raw[:])),
				"pointer_tags": starlark.Bytes(tags[:]),
			}
			if format == "virtual" {
				record["sidecar"] = starfile.NewReader("sidecar", io.NewSectionReader(view, offset+4096, 512))
				record["headers"] = starfile.NewReader("headers", io.NewSectionReader(view, offset+ibmidasd.PageBytes+8, issi.HeaderBytes))
			}
			records = append(records, starfile.NewRecord(record))
		}
		return starlark.NewList(records), nil
	})
	file := starlark.NewBuiltin("file", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var value starlark.Value
		var size int64
		if err := starlark.UnpackArgs("file", args, kwargs, "address", &value, "size", &size); err != nil {
			return nil, err
		}
		var address uint64
		if err := starlark.AsInt(value, &address); err != nil {
			return nil, err
		}
		reader, err := idx.VirtualFile(address, size)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("sls", reader), nil
	})
	pageAddress := starlark.NewBuiltin("page_address", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var offset int64
		if err := starlark.UnpackArgs("page_address", args, kwargs, "offset", &offset); err != nil {
			return nil, err
		}
		address, ok, err := idx.PageAddress(offset)
		if err != nil {
			return nil, err
		}
		if !ok {
			return starlark.None, nil
		}
		return starlark.MakeUint64(address), nil
	})
	page := starlark.NewBuiltin("page", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var offset int64
		if err := starlark.UnpackArgs("page", args, kwargs, "offset", &offset); err != nil {
			return nil, err
		}
		data, err := idx.Page(offset)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("page", data), nil
	})
	pages := starlark.NewBuiltin("pages", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var startValue, endValue starlark.Value = starlark.MakeInt(0), starlark.None
		limit := 1 << 20
		if err := starlark.UnpackArgs("pages", args, kwargs, "start?", &startValue, "end?", &endValue, "limit?", &limit); err != nil {
			return nil, err
		}
		if limit < 1 || limit > 1<<24 {
			return nil, fmt.Errorf("ibmi dasd: pages limit")
		}
		var start, end uint64
		end = ^uint64(0)
		if err := starlark.AsInt(startValue, &start); err != nil {
			return nil, err
		}
		if endValue != starlark.None {
			if err := starlark.AsInt(endValue, &end); err != nil {
				return nil, err
			}
		}
		listed := idx.Addresses(start, end)
		if len(listed) > limit {
			return nil, fmt.Errorf("ibmi dasd: %d pages exceed limit %d", len(listed), limit)
		}
		out := make([]starlark.Value, 0, len(listed))
		for _, address := range listed {
			for _, offset := range idx.Pages[address] {
				out = append(out, starlark.Tuple{starlark.MakeUint64(address), starlark.MakeInt64(offset)})
			}
		}
		return starlark.NewList(out), nil
	})
	unmapped := starlark.NewBuiltin("unmapped", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		limit := 1 << 20
		if err := starlark.UnpackArgs("unmapped", args, kwargs, "limit?", &limit); err != nil {
			return nil, err
		}
		if limit < 1 || int64(limit) < int64(len(idx.UnmappedOffsets)) {
			return nil, fmt.Errorf("ibmi dasd: %d unmapped frames exceed limit %d", len(idx.UnmappedOffsets), limit)
		}
		out := make([]starlark.Value, len(idx.UnmappedOffsets))
		for i, offset := range idx.UnmappedOffsets {
			out[i] = starlark.MakeInt64(offset)
		}
		return starlark.NewList(out), nil
	})
	return starfile.NewRecord(starlark.StringDict{"file": file, "matches": matches, "page_address": pageAddress, "page": page, "pages": pages, "unmapped": unmapped, "address_count": starlark.MakeInt(len(idx.Pages)), "scanned_pages": starlark.MakeInt64(idx.Scanned), "unmapped_pages": starlark.MakeInt64(idx.Unmapped)}), nil
}

func ibmiComponentEntryBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var e ibmidasd.ComponentEntry
	var extents starlark.Indexable
	if err := starlark.UnpackArgs("ibmi_component_entry", args, kwargs, "key", &e.Key, "attributes", &e.Attributes, "control", &e.Control, "extents", &extents, "flags", &e.Flags); err != nil {
		return nil, err
	}
	if extents.Len() < 1 || extents.Len() > 2 {
		return nil, fmt.Errorf("ibmi_component_entry: expected one or two extent dictionaries")
	}
	for i := 0; i < extents.Len(); i++ {
		d, ok := extents.Index(i).(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("ibmi_component_entry: expected extent dictionary at index %d", i)
		}
		fields := d.Items()
		for _, field := range fields {
			if _, ok := field[0].(starlark.String); !ok {
				return nil, fmt.Errorf("ibmi_component_entry: extent field names must be strings")
			}
		}
		var extent ibmidasd.ComponentExtent
		if err := starlark.UnpackArgs("component extent", nil, fields, "unit", &extent.Unit, "frame", &extent.Frame, "size_code", &extent.SizeCode, "flags", &extent.Flags); err != nil {
			return nil, err
		}
		e.Extents = append(e.Extents, extent)
	}
	b, err := ibmidasd.EncodeComponentEntry(e)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(b), nil
}

func ibmiJournalRecoveryTableBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var active *starlark.Dict
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "active_receivers", &active); err != nil {
		return nil, err
	}
	pairs := make([][2]uint64, 0, active.Len())
	for _, item := range active.Items() {
		var pair [2]uint64
		for i, v := range item {
			if err := starlark.AsInt(v, &pair[i]); err != nil {
				return nil, err
			}
		}
		pairs = append(pairs, pair)
	}
	data, err := ibmidasd.JournalRecoveryTable(pairs)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: data}, nil
}

func ibmiLibraryEntryBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var typ uint16
	var name starlark.Bytes
	var addr uint64
	if err := starlark.UnpackArgs("ibmi_library_entry", args, kwargs, "object_type", &typ, "raw_name", &name, "address", &addr); err != nil {
		return nil, err
	}
	out, err := ibmidasd.LibraryEntry(typ, []byte(name), addr)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(out), nil
}
func ibmiMachineContextNodesBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var entries starlark.Indexable
	var pages int
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "entries", &entries, "segment_pages", &pages); err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	nodes, err := ibmidasd.MachineContextNodes(rows, pages)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("machine-context-nodes", nodes), nil
}

func ibmiReservePermanentOrdinalsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var initial starlark.Bytes
	var ordinary, large uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "initial", &initial, "ordinary", &ordinary, "large", &large); err != nil {
		return nil, err
	}
	data, err := ibmidasd.ReservePermanentOrdinals([]byte(initial), ordinary, large)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(data), nil
}

func ibmiBootstrapMachineContextBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var updated uint64
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "entries", &entries, "updated", &updated); err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	data, err := ibmidasd.BootstrapMachineContext(rows, updated)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("bootstrap-machine-context", data), nil
}

func ibmiProfileIndexNodesBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "records", &entries); err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	nodes, err := ibmidasd.ProfileIndexNodes(rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("profile-index-nodes", nodes), nil
}

func ibmiPopulateProfileIndexBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var empty starlark.Value
	var growth uint64
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "empty", &empty, "growth", &growth, "records", &entries); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(empty)
	if err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	base, body, err := ibmidasd.PopulateProfileIndex(view, growth, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"base": starfile.NewReader("profile-index", base), "growth": starfile.NewReader("profile-growth", body)}), nil
}

func ibmiJobQueueBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var raw starlark.Bytes
	var public uint16
	var address, space, owner, library, created, updated uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "raw_name", &raw, "public", &public, "address", &address, "space", &space, "owner", &owner, "library", &library, "created", &created, "updated", &updated); err != nil {
		return nil, err
	}
	main, aux, err := ibmidasd.JobQueue([]byte(raw), public, address, space, owner, library, created, updated)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader("job-queue", main), "space": starfile.NewReader("job-queue-space", aux)}), nil
}

func ibmiOutputQueueBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var raw, attributes starlark.Bytes
	var address, space, owner, library, created, updated uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "raw_name", &raw, "attributes", &attributes, "address", &address, "space", &space, "owner", &owner, "library", &library, "created", &created, "updated", &updated); err != nil {
		return nil, err
	}
	main, aux, err := ibmidasd.OutputQueue([]byte(raw), []byte(attributes), address, space, owner, library, created, updated)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader("output-queue", main), "space": starfile.NewReader("output-queue-space", aux)}), nil
}

func ibmiDocumentIdentityBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var tod uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "tod", &tod); err != nil {
		return nil, err
	}
	name, calendar, err := ibmidasd.DocumentIdentity(tod)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"name": starlark.String(name), "calendar": starlark.MakeUint64(calendar)}), nil
}

func ibmiBindJournalSubject(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var primary starlark.Value
	var journal uint64
	var subject int
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "primary", &primary, "journal", &journal, "subject", &subject); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(primary)
	if err != nil {
		return nil, err
	}
	out, err := ibmidasd.BindJournalSubject(view, journal, subject)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: out}, nil
}

func ibmiDocumentIndexBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	var a, space, owner, library, created, updated uint64
	var entries *starlark.Dict
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "name", &name, "address", &a, "space", &space, "owner", &owner, "library", &library, "created", &created, "updated", &updated, "entries", &entries); err != nil {
		return nil, err
	}
	files := make([]ibmidasd.FiledObject, 0, entries.Len())
	for _, kv := range entries.Items() {
		path, ok := starlark.AsString(kv[0])
		values, tuple := kv[1].(starlark.Tuple)
		if !ok || !tuple || len(values) != 3 {
			return nil, fmt.Errorf("ibmi document index: expected path and (address, calendar, folder)")
		}
		entry := ibmidasd.FiledObject{Path: path}
		folder, ok := values[2].(starlark.Bool)
		if !ok || starlark.AsInt(values[0], &entry.Address) != nil || starlark.AsInt(values[1], &entry.Calendar) != nil {
			return nil, fmt.Errorf("ibmi document index: invalid filing values")
		}
		entry.Folder = bool(folder)
		files = append(files, entry)
	}
	primary, aux, err := ibmidasd.DocumentIndex(name, a, space, owner, library, created, updated, files)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader(name, primary), "space": starfile.NewReader(name+" space", aux)}), nil
}

func ibmiProfileTableBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var address, space, owner, library, created, updated uint64
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "address", &address, "space", &space, "owner", &owner, "library", &library, "created", &created, "updated", &updated, "records", &entries); err != nil {
		return nil, err
	}
	rows, err := boundedIndexRows(entries, 64, 528)
	if err != nil {
		return nil, err
	}
	main, aux, err := ibmidasd.ProfileTable(address, space, owner, library, created, updated, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader("profile-table", main), "space": starfile.NewReader("profile-table-space", aux)}), nil
}

func ibmiNewLibraryIndexBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var segment uint64
	var pages int
	var entries starlark.Indexable
	if err := starlark.UnpackArgs("ibmi_new_library_index", args, kwargs, "segment", &segment, "segment_pages", &pages, "entries", &entries); err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	ix, err := ibmidasd.NewLibraryIndex(segment, pages, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"control": starfile.NewReader("library-index-control", ix.Control), "nodes": starfile.NewReader("library-index-nodes", ix.Nodes)}), nil
}

func indexRows(entries starlark.Indexable) ([][]byte, error) {
	return boundedIndexRows(entries, 1<<20, 53)
}

func boundedIndexRows(entries starlark.Indexable, maxRecords, maxSize int) ([][]byte, error) {
	if entries.Len() > maxRecords {
		return nil, fmt.Errorf("ibmi index: record count exceeds segment capacity")
	}
	rows := make([][]byte, entries.Len())
	for i := range rows {
		item, ok := entries.Index(i).(starlark.Bytes)
		if !ok || len(item) > maxSize {
			return nil, fmt.Errorf("ibmi index: expected a byte record of at most %d bytes at %d", maxSize, i)
		}
		rows[i] = []byte(item)
	}
	return rows, nil
}

func ibmiJournalStreamHeadersBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var headers starlark.Bytes
	var written int
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "headers", &headers, "written", &written); err != nil {
		return nil, err
	}
	result, err := ibmidasd.JournalStreamHeaders([]byte(headers), written)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(result), nil
}

func ibmiTaggedHeadersBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var base starlark.Bytes
	var fields starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "headers", &base, "pointer_offsets", &fields); err != nil {
		return nil, err
	}
	if len(base) != issi.HeaderBytes || fields.Len() > issi.PageBytes/16 {
		return nil, fmt.Errorf("%s: expected eight sector headers and page-relative pointer offsets", b.Name())
	}
	var tags [8]uint32
	for i := 0; i < fields.Len(); i++ {
		var offset uint32
		if err := starlark.AsInt(fields.Index(i), &offset); err != nil || offset >= issi.PageBytes || offset%16 != 0 {
			return nil, fmt.Errorf("%s: invalid 16-byte pointer offset at index %d", b.Name(), i)
		}
		tags[offset/512] |= 1 << (31 - (offset%512)/16)
	}
	result := []byte(base)
	for i, mask := range tags {
		if result[i*8+7]&8 != 0 {
			return nil, fmt.Errorf("%s: expected original address headers", b.Name())
		}
		issi.PutSectorTags((*[8]byte)(result[i*8:]), mask)
	}
	return starlark.Bytes(result), nil
}

func ibmiIFSDirectoryLinkTableBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var directory, parent uint64
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "directory", &directory, "parent", &parent, "entries", &entries); err != nil {
		return nil, err
	}
	rows, err := boundedIndexRows(entries, ibmidasd.MaxIFSDirectoryEntries, 0x130)
	if err != nil {
		return nil, err
	}
	data, err := ibmidasd.IFSDirectoryLinkTable(directory, parent, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("IFS directory link table", data), nil
}

func ibmiIFSRootIndexBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var address, owner, library, created, updated, scan uint64
	var roots *starlark.Dict
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "address", &address, "owner", &owner, "library", &library,
		"created", &created, "updated", &updated, "scan", &scan, "roots", &roots); err != nil {
		return nil, err
	}
	bindings := make(map[string]uint64, roots.Len())
	for _, item := range roots.Items() {
		name, ok := starlark.AsString(item[0])
		var value uint64
		if !ok || starlark.AsInt(item[1], &value) != nil {
			return nil, fmt.Errorf("expected filesystem name and segment base")
		}
		bindings[name] = value
	}
	data, err := ibmidasd.IFSRootIndex(address, owner, library, created, updated, scan, bindings)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("IFS root index", data), nil
}

func ibmiIFSSystemRootBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var address, owner, filesystem, created uint64
	var entries starlark.Indexable
	name := "QP0DSystem Root"
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "address", &address, "owner", &owner, "filesystem", &filesystem, "created", &created, "entries", &entries, "name?", &name); err != nil {
		return nil, err
	}
	rows, err := boundedIndexRows(entries, ibmidasd.MaxIFSDirectoryEntries, 0x130)
	if err != nil {
		return nil, err
	}
	build := ibmidasd.NewIFSSystemRoot
	switch name {
	case "QP0DSystem Root":
	case "QOpenSys":
		build = ibmidasd.NewIFSOpenSysRoot
	default:
		return nil, fmt.Errorf("unsupported IBM i filesystem root %q", name)
	}
	data, err := build(address, owner, filesystem, created, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("IFS system root", data), nil
}

func ibmiIFSStreamBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var p ibmidasd.IFSStreamPlacement
	var payload starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "name", &p.Name, "address", &p.Address, "slot", &p.Slot,
		"filesystem", &p.Filesystem, "owner", &p.Owner, "created", &p.Created, "file_number", &p.FileNumber,
		"mode", &p.Mode, "ccsid", &p.CCSID, "data", &payload); err != nil {
		return nil, err
	}
	reader, err := newBinaryByteView(payload)
	if err != nil {
		return nil, err
	}
	link, data, err := ibmidasd.NewIFSStream(p, reader)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{
		"link": starlark.Bytes(link),
		"data": starfile.NewReader("IFS stream", data),
	}), nil
}

func ibmiIFSDirectoryLinkBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var p ibmidasd.IFSDirectoryPlacement
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "name", &p.Name, "address", &p.Address, "slot", &p.Slot, "filesystem", &p.Filesystem, "file_number", &p.FileNumber, "children", &p.Children,
		"created", &p.Created, "changed", &p.Changed, "modified", &p.Modified, "accessed", &p.Accessed, "mode?", &p.Mode,
		"entries?", &p.Entries); err != nil {
		return nil, err
	}
	row, err := ibmidasd.NewIFSDirectoryLink(p)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(row), nil
}

func ibmiIFSDirectoryBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var link starlark.Bytes
	var entries starlark.Indexable
	var owner, journal, vnode uint64
	var public uint16
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "link", &link, "entries", &entries, "owner", &owner, "journal", &journal, "vnode", &vnode, "public", &public); err != nil {
		return nil, err
	}
	rows, err := boundedIndexRows(entries, ibmidasd.MaxIFSDirectoryEntries, 0x130)
	if err != nil {
		return nil, err
	}
	data, err := ibmidasd.NewIFSDirectory([]byte(link), rows, owner, journal, vnode, public)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("IFS directory", data), nil
}

func ibmiProfileInsertBufferBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var owner uint64
	var entries starlark.Indexable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "profile", &owner, "entries", &entries); err != nil {
		return nil, err
	}
	rows, err := indexRows(entries)
	if err != nil {
		return nil, err
	}
	buf, err := ibmidasd.ProfileInsertBuffer(owner, rows)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("profile-insert-buffer", buf), nil
}

func ibmiNewComponentDirectoryBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var segment, index, firstFrame uint64
	var source starlark.Value
	if err := starlark.UnpackArgs("ibmi_new_component_directory", args, kwargs, "segment", &segment, "index_segment", &index, "first_frame", &firstFrame, "source", &source); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	d, err := ibmidasd.NewComponentDirectory(segment, index, firstFrame, view)
	if err != nil {
		return nil, err
	}
	return starfile.NewRecord(starlark.StringDict{"control": starfile.NewReader("component-control", d.Control), "leaves": starfile.NewReader("component-leaves", d.Leaves), "index": starfile.NewReader("component-index", d.Index)}), nil
}

func ibmiNewComponentLeafBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var segment, previous uint64
	var flags uint32
	var count uint16
	var entries starlark.Indexable
	if err := starlark.UnpackArgs("ibmi_new_component_leaf", args, kwargs, "segment", &segment, "previous", &previous, "header_flags", &flags, "header_count", &count, "entries", &entries); err != nil {
		return nil, err
	}
	if entries.Len() > 100 {
		return nil, fmt.Errorf("ibmi_new_component_leaf: at most 100 entries fit in a leaf")
	}
	slots := make([][]byte, entries.Len())
	for i := range slots {
		slot, ok := entries.Index(i).(starlark.Bytes)
		if !ok || len(slot) != 40 {
			return nil, fmt.Errorf("ibmi_new_component_leaf: expected a 40-byte slot at %d", i)
		}
		slots[i] = []byte(slot)
	}
	page, err := ibmidasd.NewComponentLeaf(segment, previous, flags, count, slots)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(page), nil
}

func ibmiComponentLeafBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs("ibmi_component_leaf", args, kwargs, "source", &source); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	leaf, err := ibmidasd.ReadComponentLeaf(view)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(leaf)
	if err != nil {
		return nil, err
	}
	return starlark.Call(thread, starjson.Module.Members["decode"], starlark.Tuple{starlark.String(data)}, nil)
}

func ibmiLIDDirectoryBuiltin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var offset int64
	maximum := 4096
	if err := starlark.UnpackArgs("ibmi_lid_directory", args, kwargs, "source", &source, "offset?", &offset, "maximum_entries?", &maximum); err != nil {
		return nil, err
	}
	if maximum < 1 || maximum > 65536 {
		return nil, fmt.Errorf("ibmi_lid_directory: entry budget")
	}
	view, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	entries, _, err := ibmiimd.ReadDirectory(view, offset, maximum)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	return starlark.Call(thread, starjson.Module.Members["decode"], starlark.Tuple{starlark.String(encoded)}, nil)
}

func ibmiProceduresBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var name string
	maximum := 64
	maximumBytes := int64(64 << 20)
	if err := starlark.UnpackArgs("ibmi_procedures", args, kwargs, "source", &source, "name", &name, "maximum_matches?", &maximum, "maximum_bytes?", &maximumBytes); err != nil {
		return nil, err
	}
	view, err := newBinaryByteView(source)
	if err != nil {
		return nil, err
	}
	encoded, err := binaryapi.EncodeText(name, "ibm037", false)
	if err != nil {
		return nil, err
	}
	procedures, err := ibmiimd.FindProcedure(view, encoded, maximum, maximumBytes)
	if err != nil {
		return nil, err
	}
	var records []starlark.Value
	for _, p := range procedures {
		records = append(records, starfile.NewRecord(starlark.StringDict{"record_offset": starlark.MakeInt64(p.RecordOffset), "entry": starlark.MakeUint64(p.Entry), "name": starlark.String(name)}))
	}
	return starlark.NewList(records), nil
}

func ibmiNewFreeSpaceMapBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var frames, pages uint32
	var spans starlark.Iterable
	if err := starlark.UnpackArgs("ibmi_new_free_space_map", args, kwargs, "unit_frames", &frames, "segment_pages", &pages, "allocated?", &spans); err != nil {
		return nil, err
	}
	ranges, err := ibmiFrameRanges(spans)
	if err != nil {
		return nil, err
	}
	r, err := ibmidasd.NewNormalFreeSpaceMap(frames, pages, ranges)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("normal-free-space-map", r), nil
}

func ibmiFrameRanges(spans starlark.Iterable) ([]ibmidasd.FrameRange, error) {
	var ranges []ibmidasd.FrameRange
	if spans != nil {
		iter := spans.Iterate()
		defer iter.Done()
		var span starlark.Value
		for iter.Next(&span) {
			pair, ok := span.(starlark.Indexable)
			if !ok || pair.Len() != 2 {
				return nil, fmt.Errorf("ibmi frame ranges: expected (first, count) pairs")
			}
			var r ibmidasd.FrameRange
			if err := starlark.AsInt(pair.Index(0), &r.First); err != nil {
				return nil, err
			}
			if err := starlark.AsInt(pair.Index(1), &r.Count); err != nil {
				return nil, err
			}
			ranges = append(ranges, r)
		}
	}
	return ranges, nil
}

func ibmiPlaceNormalExtentsBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var frames uint32
	var spans, sizes starlark.Iterable
	if err := starlark.UnpackArgs("ibmi_place_normal_extents", args, kwargs, "unit_frames", &frames, "sizes", &sizes, "allocated?", &spans); err != nil {
		return nil, err
	}
	ranges, err := ibmiFrameRanges(spans)
	if err != nil {
		return nil, err
	}
	iter := sizes.Iterate()
	defer iter.Done()
	var v starlark.Value
	var counts []uint32
	for iter.Next(&v) {
		var n uint32
		if err := starlark.AsInt(v, &n); err != nil {
			return nil, err
		}
		counts = append(counts, n)
	}
	placed, err := ibmidasd.PlaceNormalExtents(frames, ranges, counts)
	if err != nil {
		return nil, err
	}
	out := make([]starlark.Value, len(placed))
	for i, r := range placed {
		out[i] = starlark.MakeUint(uint(r.First))
	}
	return starlark.NewList(out), nil
}

func ibmiSQLRecordFormatBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var ddl, name string
	var file uint64
	ccsid, flags := uint16(0xffff), uint8(2)
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "ddl", &ddl, "name", &name, "file", &file, "definition_ccsid?", &ccsid, "format_flags?", &flags); err != nil {
		return nil, err
	}
	body, _, err := ibmidasd.CompileSQLRecordFormat(ddl, name, file, ccsid, flags)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("sql-record-format", bytes.NewReader(body)), nil
}

func sqlRegistrations(statements starlark.Iterable, name string) ([]ibmidasd.SQLRegistration, error) {
	var registrations []ibmidasd.SQLRegistration
	it := statements.Iterate()
	defer it.Done()
	var item starlark.Value
	for it.Next(&item) {
		pair, ok := item.(starlark.Tuple)
		if !ok || len(pair) < 2 || len(pair) > 3 {
			return nil, fmt.Errorf("%s: expected (schema, statement[, compiled])", name)
		}
		var r ibmidasd.SQLRegistration
		if err := starlark.UnpackPositionalArgs(name, pair, nil, 2, &r.Schema, &r.Statement, &r.Compiled); err != nil {
			return nil, err
		}
		registrations = append(registrations, r)
	}
	return registrations, nil
}

func ibmiSQLParameterRowsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var statements starlark.Iterable
	var storage uint64
	var withIndex, withRoutineArguments bool
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "declarations", &statements, "storage?", &storage, "with_index?", &withIndex, "with_routine_arguments?", &withRoutineArguments); err != nil {
		return nil, err
	}
	registrations, err := sqlRegistrations(statements, b.Name())
	if err != nil {
		return nil, err
	}
	data, err := ibmidasd.SQLParameterRows(registrations)
	if err != nil {
		return nil, err
	}
	result := starlark.StringDict{"records": starlark.Bytes(data.Records), "overflow": starlark.Bytes(data.Overflow)}
	if storage != 0 {
		sections, err := data.MemberSections(storage)
		if err != nil {
			return nil, err
		}
		result["data_section"] = starfile.NewReader("parameter-rows", bytes.NewReader(sections.Data))
		result["overflow_section"] = starfile.NewReader("parameter-overflow", bytes.NewReader(sections.Overflow))
		result["allocation_section"] = starfile.NewReader("parameter-allocation", bytes.NewReader(sections.Allocation))
	}
	if withIndex {
		index, err := data.Index()
		if err != nil {
			return nil, err
		}
		result["index_root"] = starfile.NewReader("parameter-index-root", bytes.NewReader(index.Root))
	}
	if withRoutineArguments {
		arguments, err := ibmidasd.RoutineArguments(registrations)
		if err != nil {
			return nil, err
		}
		signatures := make(starlark.Tuple, len(arguments))
		arrays := make(starlark.Tuple, len(arguments))
		definitions := make(starlark.Tuple, len(arguments))
		for i, argument := range arguments {
			signatures[i] = starlark.Bytes(argument.Signature)
			arrays[i] = starlark.Bytes(argument.ParameterArray)
			definitions[i] = starlark.Bytes(argument.Definition)
		}
		result["signatures"] = signatures
		result["parameter_arrays"] = arrays
		result["routine_definitions"] = definitions
	}
	return starfile.NewRecord(result), nil
}

func ibmiSQLRoutineColumnsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var statements starlark.Iterable
	var definer, path string
	var created uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "declarations", &statements, "definer", &definer, "sql_path", &path, "created", &created); err != nil {
		return nil, err
	}
	registrations, err := sqlRegistrations(statements, b.Name())
	if err != nil {
		return nil, err
	}
	columns, err := ibmidasd.SQLRoutineCatalog(registrations, definer, path, created)
	if err != nil {
		return nil, err
	}
	return sqlColumnRows(columns)
}

func ibmiSQLRoutineDependenciesBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var statements starlark.Iterable
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "declarations", &statements); err != nil {
		return nil, err
	}
	registrations, err := sqlRegistrations(statements, b.Name())
	if err != nil {
		return nil, err
	}
	rows, err := ibmidasd.SQLRoutineDependencies(registrations)
	if err != nil {
		return nil, err
	}
	return sqlColumnRows(rows)
}

func sqlColumnRows(columns []map[string][]byte) (starlark.Tuple, error) {
	var err error
	rows := make(starlark.Tuple, len(columns))
	for i, row := range columns {
		rows[i], err = sqlColumnDict(row)
		if err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func sqlColumnDict(row map[string][]byte) (*starlark.Dict, error) {
	d := starlark.NewDict(len(row))
	for k, v := range row {
		if err := d.SetKey(starlark.String(k), starlark.Bytes(v)); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func ibmiSQLRowIDColumnsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var ddl, definer string
	var defined uint64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "declaration", &ddl, "definer", &definer, "defined", &defined); err != nil {
		return nil, err
	}
	row, err := ibmidasd.SQLRowIDColumns(ddl, definer, defined)
	if err != nil {
		return nil, err
	}
	return sqlColumnDict(row)
}

func ibmiSQLTriggerColumnsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var space starlark.Value
	var library, table, sqlName string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "space", &space, "library", &library, "table", &table, "sql_name?", &sqlName); err != nil {
		return nil, err
	}
	data, err := bytesForBinaryValueLimited(space, 1<<24)
	if err != nil {
		return nil, err
	}
	columns, err := ibmidasd.SQLTriggerCatalog(data, library, table, sqlName)
	if err != nil {
		return nil, err
	}
	return sqlColumnRows(columns)
}

func ibmiSQLTableFieldColumnsBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var format starlark.Value
	var library, table, owner, sqlName string
	attribute := "TB"
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "format", &format, "library", &library, "table", &table, "owner", &owner, "sql_name?", &sqlName, "attribute?", &attribute); err != nil {
		return nil, err
	}
	data, err := bytesForBinaryValueLimited(format, 1<<24)
	if err != nil {
		return nil, err
	}
	rows, err := ibmidasd.SQLTableFieldCatalog(data, library, table, sqlName, owner, attribute)
	if err != nil {
		return nil, err
	}
	return sqlColumnRows(rows)
}

func ibmiSQLFieldIndexBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var records starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "records", &records); err != nil {
		return nil, err
	}
	data, err := bytesForBinaryValueLimited(records, 1<<24)
	if err != nil {
		return nil, err
	}
	nodes, changes, err := ibmidasd.SQLFieldIndex(data)
	if err != nil {
		return nil, err
	}
	counts := make(starlark.Tuple, len(changes))
	for i, n := range changes {
		counts[i] = starlark.MakeUint64(uint64(n))
	}
	return starfile.NewRecord(starlark.StringDict{"nodes": starfile.NewReader("field-index-nodes", nodes), "changes": counts}), nil
}

func profileUIDNodesBuiltin(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var bindings *starlark.Dict
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "profiles", &bindings); err != nil {
		return nil, err
	}
	return profileUIDNodeFile(bindings, ibmidasd.ProfileUIDNodes)
}

func profileUIDNodeFile(bindings *starlark.Dict, build func(map[uint32]uint64) (storage.Reader, error)) (starlark.Value, error) {
	profiles := make(map[uint32]uint64, bindings.Len())
	for _, pair := range bindings.Items() {
		var id uint32
		var address uint64
		if err := starlark.AsInt(pair[0], &id); err != nil {
			return nil, err
		}
		if err := starlark.AsInt(pair[1], &address); err != nil {
			return nil, err
		}
		profiles[id] = address
	}
	nodes, err := build(profiles)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("profile-uid-nodes", nodes), nil
}
