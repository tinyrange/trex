package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/tinyrange/trex/binary/ibmidasd"
	"github.com/tinyrange/trex/storage"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// Builtin exposes stored sections without pretending they are restored objects.
func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var file starfile.File
	maximum := 100000
	profile := "catalog"
	if err := starlark.UnpackArgs("ibmi_save", args, kwargs, "file", &file, "maximum_entries?", &maximum, "profile?", &profile); err != nil {
		return nil, err
	}
	a, err := OpenProfile(file, maximum, profile)
	if err != nil {
		return nil, err
	}
	objects := make([]starlark.Value, len(a.Objects))
	for i, o := range a.Objects {
		sections := make([]starlark.Value, len(o.Sections))
		for j, s := range o.Sections {
			sections[j] = starfile.NewRecord(starlark.StringDict{"data": s.Data, "stored_size": starlark.MakeInt64(s.Data.Size()), "logical_size": starlark.MakeUint(uint(s.LogicalSize)), "address": starlark.MakeUint64(s.Address)})
		}
		relocate := starlark.NewBuiltin("relocate_program_auxiliary", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var section int
			var owner uint64
			if err := starlark.UnpackArgs("relocate_program_auxiliary", args, kwargs, "section", &section, "owner", &owner); err != nil {
				return nil, err
			}
			r, err := o.RelocateProgramAuxiliary(section, owner)
			if err != nil {
				return nil, err
			}
			return starfile.NewReader("program-auxiliary", r), nil
		})
		primary := primaryBuiltin("restore_program_primary", o, qsysBinding)
		initial := primaryBuiltin("restore_ipl_program_primary", o, qfileiplBinding)
		bootstrap := primaryBuiltin("restore_bootstrap_program_primary", o, qfileinBinding)
		auxiliary := starlark.NewBuiltin("restore_program_auxiliary", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var section int
			var addresses starlark.Iterable
			if err := starlark.UnpackArgs("restore_program_auxiliary", args, kwargs, "section", &section, "installed", &addresses); err != nil {
				return nil, err
			}
			installed, err := programAddresses(addresses)
			if err != nil {
				return nil, err
			}
			r, err := o.RestoreProgramAuxiliary(section, installed)
			if err != nil {
				return nil, err
			}
			return starfile.NewReader("program-auxiliary", r), nil
		})
		space := starlark.NewBuiltin("restore_bootstrap_space", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var installed, library, tod uint64
			if err := starlark.UnpackArgs("restore_bootstrap_space", args, kwargs, "installed", &installed, "library", &library, "tod", &tod); err != nil {
				return nil, err
			}
			r, err := o.RestoreBootstrapSpace(installed, library, tod)
			if err != nil {
				return nil, err
			}
			return starfile.NewReader("bootstrap-space", r), nil
		})

		language := starlark.NewBuiltin("restore_lic_language", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var address uint64
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "address", &address); err != nil {
				return nil, err
			}
			r, err := o.RestoreLICLanguage(address)
			if err != nil {
				return nil, err
			}
			return starfile.NewReader("lic-language", r), nil
		})

		fields := starlark.StringDict{
			"restore_lic_language":              language,
			"restore_ipl_program_primary":       initial,
			"restore_command":                   pairedRestoreBuiltin("command", o.RestoreCommand),
			"restore_index":                     pairedRestoreBuiltin("index", o.RestoreIndex),
			"restore_bootstrap_program_primary": bootstrap,
			"restore_program_auxiliary":         auxiliary,
			"restore_bootstrap_space":           space,
			"restore_program_primary":           primary,
			"relocate_program_auxiliary":        relocate,
			"name":                              starlark.String(o.Name),
			"raw_name":                          starlark.Bytes(o.RawName),
			"group":                             starlark.MakeInt(o.Group),
			"offset":                            starlark.MakeInt64(o.Offset),
			"object_type":                       starlark.MakeUint(uint(o.Type)),
			"release":                           starlark.String(fmt.Sprintf("%04x", o.Release)),
			"target_release":                    starlark.String(fmt.Sprintf("%04x", o.TargetRelease)),
			"declared_data_blocks":              starlark.MakeUint(uint(o.DeclaredDataBlocks)),
			"header":                            o.Header,
			"stored_data":                       o.Data,
			"trailer":                           o.Trailer,
			"sections":                          starlark.NewList(sections),
		}
		for name, method := range objectMethods {
			fields[name] = method(o)
		}
		objects[i] = starfile.NewRecord(fields)
	}
	padding := make([]starlark.Value, len(a.Padding))
	for i, p := range a.Padding {
		padding[i] = p
	}
	names := starlark.NewBuiltin("saved_profile_names", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		names, err := a.SavedProfileNames()
		if err != nil {
			return nil, err
		}
		d := starlark.NewDict(len(names))
		for _, address := range slices.Sorted(maps.Keys(names)) {
			if err := d.SetKey(starlark.MakeUint64(address), starlark.String(names[address])); err != nil {
				return nil, err
			}
		}
		return d, nil
	})
	descriptions := starlark.NewBuiltin("library_description_slots", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var references bool
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "include_references?", &references); err != nil {
			return nil, err
		}
		rows, err := a.libraryDescriptions(references)
		if err != nil {
			return nil, err
		}
		values := make([]starlark.Value, len(rows))
		for i, row := range rows {
			values[i] = starlark.Bytes(row)
		}
		return starlark.NewList(values), nil
	})
	queueList := func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		read := a.JobQueues
		if b.Name() == "output_queues" {
			read = a.OutputQueues
		}
		defs, err := read()
		if err != nil {
			return nil, err
		}
		rows := make([]starlark.Value, len(defs))
		for i, d := range defs {
			fields := starlark.StringDict{"name": starlark.String(d.Name), "raw_name": starlark.Bytes(d.RawName), "owner": starlark.String(d.Owner), "library": starlark.String(d.Library), "public": starlark.MakeUint(uint(d.Public))}
			if d.Attributes != nil {
				fields["attributes"] = starlark.Bytes(d.Attributes)
			}
			rows[i] = starfile.NewRecord(fields)
		}
		return starlark.NewList(rows), nil
	}
	ifsEntries := starlark.NewBuiltin("ifs_entries", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		entries, err := a.IFSEntries()
		if err != nil {
			return nil, err
		}
		rows := make([]starlark.Value, len(entries))
		for i, e := range entries {
			var data starlark.Value = starlark.None
			if e.Data != nil {
				data = e.Data
			}
			var directory starlark.Value = starlark.None
			if d := e.Directory; d != nil {
				directory = starfile.NewRecord(starlark.StringDict{"mode": starlark.MakeUint(uint(d.Mode)), "owner": starlark.String(d.Owner), "group": starlark.String(d.Group), "accessed": starlark.MakeUint64(d.Accessed)})
			}
			rows[i] = starfile.NewRecord(starlark.StringDict{"directory": directory, "path": starlark.String(e.Path), "data": data, "raw_name": starlark.Bytes(e.RawName), "restore_link": ifsLinkBuiltin(e), "restore_stream": ifsStreamBuiltin(e)})
		}
		return starlark.NewList(rows), nil
	})
	databaseFiles := starlark.NewBuiltin("database_files", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		files, err := a.DatabaseFiles()
		if err != nil {
			return nil, err
		}
		rows := make([]starlark.Value, len(files))
		for i, f := range files {
			formats := make([]starlark.Value, len(f.Formats))
			for j, format := range f.Formats {
				formats[j] = starfile.NewRecord(starlark.StringDict{"name": starlark.String(format.Name), "data": format.Data})
			}
			members := make([]starlark.Value, len(f.Members))
			for j, m := range f.Members {
				sectionCount := 0
				if m.storage != nil {
					sectionCount = len(m.storage.Sections)
				}
				indexSections := 0
				if m.index != nil {
					indexSections = len(m.index.Sections)
				}
				members[j] = starfile.NewRecord(starlark.StringDict{
					"index_section_count":   starlark.MakeInt(indexSections),
					"storage_section_count": starlark.MakeInt(sectionCount), "name": starlark.String(m.Name), "descriptor": starlark.MakeUint64(m.Descriptor), "attributes": m.Attributes, "check_storage": starlark.MakeUint64(m.CheckStorage),
				})
			}
			var logicalAttributes starlark.Value = starlark.None
			if f.logicalAttributes != nil {
				logicalAttributes = f.logicalAttributes
			}
			fields := starlark.StringDict{
				"logical_member_attributes": logicalAttributes,
				"has_saved_triggers":        starlark.Bool(f.savedTriggers != nil),
				"group":                     starlark.MakeInt(f.Group),
				"members":                   starlark.NewList(members),
				"name":                      starlark.String(f.Name),
				"raw_name":                  starlark.Bytes(f.RawName),
				"library":                   starlark.String(f.Library),
				"owner":                     starlark.String(f.Owner),
				"public":                    starlark.MakeUint(uint(f.Public)),
				"description":               f.Description,
				"formats":                   starlark.NewList(formats),
			}
			for name, method := range databaseMethods {
				fields[name] = method(f, files, a.Objects)
			}
			rows[i] = starfile.NewRecord(fields)
		}
		return starlark.NewList(rows), nil
	})
	fields := starlark.StringDict{
		"ifs_entries":               ifsEntries,
		"database_files":            databaseFiles,
		"library_description_slots": descriptions,
		"job_queues":                starlark.NewBuiltin("job_queues", queueList),
		"output_queues":             starlark.NewBuiltin("output_queues", queueList),
		"saved_profile_names":       names,
		"profile":                   starlark.String(a.Profile),
		"catalog_present":           starlark.Bool(a.CatalogPresent),
		"objects":                   starlark.NewList(objects),
		"groups":                    starlark.MakeInt(a.Groups),
		"padding":                   starlark.NewList(padding),
	}
	for name, method := range archiveMethods {
		fields[name] = method(a)
	}
	return starfile.NewRecord(fields), nil
}

func saveFilesBuiltin(a *Archive) *starlark.Builtin {
	return starlark.NewBuiltin("save_files", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		files, err := a.saveFiles()
		if err != nil {
			return nil, err
		}
		rows := make(starlark.Tuple, len(files))
		for i, s := range files {
			restore := starlark.NewBuiltin("restore_save_file", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
				var addresses starlark.Tuple
				var library, owner, tod uint64
				var format, operations starlark.Bytes
				if err := starlark.UnpackArgs(b.Name(), args, kwargs, "placements", &addresses, "library", &library, "owner", &owner, "tod", &tod, "device_format", &format, "operations", &operations); err != nil {
					return nil, err
				}
				dest, err := programAddresses(addresses)
				if err != nil {
					return nil, err
				}
				parts, err := s.restore(dest, library, owner, tod, []byte(format), []byte(operations))
				if err != nil {
					return nil, err
				}
				return databaseSegmentValues(parts), nil
			})
			rows[i] = starfile.NewRecord(starlark.StringDict{"name": starlark.String(s.name), "raw_name": starlark.Bytes(s.raw), "owner": starlark.String(s.owner), "stream_pages": starlark.MakeInt64(1 + s.object.Sections[1].Data.Size()/pageSize), "restore": restore})
		}
		return rows, nil
	})
}

func restoreDocumentBuiltin(e DocumentLibraryEntry, create bool) *starlark.Builtin {
	name := "restore_document"
	folder := e.Object.Type == 0x1912
	if folder {
		name = "restore_folder"
	}
	if create {
		name = "copy_document"
		if folder {
			name = "create_folder"
		}
	}
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var p DocumentPlacement
		var children *starlark.List
		var changedCalendar, created, contentChanged uint64
		var folderName string
		var public uint16
		params := []any{"address", &p.Address, "parent", &p.Parent, "library", &p.Library, "owner", &p.Owner,
			"object_name", &p.ObjectName, "system", &p.System, "calendar", &p.Calendar, "parent_system", &p.ParentSystem, "parent_calendar", &p.ParentCalendar,
			"updated", &p.Updated, "filed", &p.Filed, "last_used", &p.LastUsed}
		if create && !folder {
			params = append(params, "created", &created, "changed_calendar", &changedCalendar)
		} else if create {
			params = append(params, "name", &folderName, "created", &created, "content_changed", &contentChanged, "changed_calendar", &changedCalendar, "public", &public, "children", &children)
		} else if folder {
			params = append(params, "children", &children, "changed_calendar?", &changedCalendar)
		}
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, params...); err != nil {
			return nil, err
		}
		var src storage.Reader
		var tags []int
		var err error
		if folder {
			files := make([]storage.Reader, children.Len())
			for i := range files {
				f, ok := children.Index(i).(storage.Reader)
				if !ok {
					return nil, fmt.Errorf("ibmi save: expected restored child file")
				}
				files[i] = f
			}
			if create {
				src, tags, err = e.CreateFolder(p, folderName, created, contentChanged, changedCalendar, public, files)
			} else {
				src, tags, err = e.RestoreFolder(p, files, changedCalendar)
			}
		} else if create {
			src, tags, err = e.CopyShellDocument(p, created, changedCalendar)
		} else {
			src, tags, err = e.RestoreDocument(p)
		}
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"data": starfile.NewReader(e.Name, src), "tags": tagOffsets(tags)}), nil
	})
}

func documentRootBuiltin(e DocumentLibraryEntry) *starlark.Builtin {
	return starlark.NewBuiltin("document_root", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var a, library, owner, created, filed, updated uint64
		var system string
		var children *starlark.List
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "address", &a, "library", &library, "owner", &owner, "created", &created,
			"filed", &filed, "updated", &updated, "system", &system, "children", &children); err != nil {
			return nil, err
		}
		files := make([]storage.Reader, children.Len())
		for i := range files {
			f, ok := children.Index(i).(storage.Reader)
			if !ok {
				return nil, fmt.Errorf("ibmi save: expected filed root child")
			}
			files[i] = f
		}
		src, tags, err := e.DocumentRoot(a, library, owner, created, filed, updated, system, files)
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"data": starfile.NewReader("document root", src), "tags": tagOffsets(tags)}), nil
	})
}

func documentEntriesBuiltin(a *Archive) *starlark.Builtin {
	return starlark.NewBuiltin("document_entries", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		entries, err := a.DocumentLibraryEntries()
		if err != nil {
			return nil, err
		}
		out := make(starlark.Tuple, len(entries))
		for i, e := range entries {
			restore := restoreDocumentBuiltin(e, false)
			fields := starlark.StringDict{restore.Name(): restore, "calendar": starlark.MakeUint64(e.Calendar), "name": starlark.String(e.Name), "parent": starlark.String(e.Parent), "description": starlark.String(e.Description), "owner": starlark.String(e.Owner), "folder": starlark.Bool(e.Object.Type == 0x1912), "system_name": starlark.String(e.Object.Name), "address": starlark.MakeUint64(e.Object.Sections[0].Address)}
			if e.Object.Type == 0x1912 && e.Parent == "" {
				fields["document_root"] = documentRootBuiltin(e)
				fields["create_folder"] = restoreDocumentBuiltin(e, true)
			} else if e.Object.Type == 0x190e {
				fields["copy_document"] = restoreDocumentBuiltin(e, true)
			}
			out[i] = starfile.NewRecord(fields)
		}
		return out, nil
	})
}

func sharedFilesBuiltin(a *Archive, single bool) *starlark.Builtin {
	name := "restore_shared_files"
	if single {
		name = "restore_shared_file_pair"
	}
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var libraryName, physicalName, one string
		var names, addrs starlark.Tuple
		var library, owner, formatOwner, directoryOwner, tod uint64
		var options physicalRestoreOptions
		logicalArg, argName := any(&names), "logicals"
		if single {
			logicalArg, argName = &one, "logical"
		}
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "library_name", &libraryName, "physical", &physicalName,
			argName, logicalArg, "placement", &addrs, "library", &library, "owner", &owner,
			"format_owner", &formatOwner, "directory_owner", &directoryOwner, "tod", &tod, "ccsid?", &options.ccsid, "private_grant?", &options.privateGrant); err != nil {
			return nil, err
		}
		if single {
			names = starlark.Tuple{starlark.String(one)}
		}
		n := len(names)
		if n == 0 || len(addrs) != n+4 {
			return nil, fmt.Errorf("ibmi save: invalid shared file placement count")
		}
		placement, err := programAddresses(addrs)
		if err != nil {
			return nil, err
		}
		p := sharedFilePlacement{physical: placement[0], format: placement[1], logicals: placement[2 : 2+n], dataDirectory: placement[2+n]}
		p.formatDirectory = placement[3+n]
		files, err := a.DatabaseFiles()
		if err != nil {
			return nil, err
		}
		requested := make(map[string]bool, len(names))
		order := make([]string, len(names))
		for i, v := range names {
			n, ok := starlark.AsString(v)
			if !ok || n == "" || n == physicalName || requested[n] {
				return nil, fmt.Errorf("ibmi save: invalid or duplicate logical file name")
			}
			requested[n], order[i] = true, n
		}
		selected := make(map[string]DatabaseFile)
		for _, f := range files {
			if f.Library == libraryName && (f.Name == physicalName || requested[f.Name]) {
				if _, found := selected[f.Name]; found {
					return nil, fmt.Errorf("ibmi save: ambiguous database file %s/%s", libraryName, f.Name)
				}
				selected[f.Name] = f
			}
		}
		if len(selected) != len(names)+1 {
			return starlark.None, nil
		}
		physical := selected[physicalName]
		additional, err := hasOtherLogicalDependent(files, physical, requested)
		if err != nil {
			return nil, err
		}
		if additional {
			return starlark.None, nil
		}
		logicals := make([]DatabaseFile, len(order))
		for i, n := range order {
			logicals[i] = selected[n]
		}
		r, err := physical.restoreSharedFiles(logicals, p, library, owner, formatOwner, directoryOwner, tod, options)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return starlark.None, nil
		}
		result := starlark.StringDict{
			"physical": &starfile.Bytes{Data: r.physical}, "format": &starfile.Bytes{Data: r.format},
			"data_directory": &starfile.Bytes{Data: r.dataDirectory}, "format_directory": &starfile.Bytes{Data: r.formatDirectory},
			"physical_format_tag": starlark.MakeInt(r.physicalTag),
		}
		if single {
			result["logical"], result["logical_base_tag"] = &starfile.Bytes{Data: r.logicals[0]}, starlark.MakeInt(r.logicalTags[0])
		} else {
			parts, tags := make(starlark.Tuple, len(names)), make(starlark.Tuple, len(names))
			for i, body := range r.logicals {
				parts[i], tags[i] = &starfile.Bytes{Data: body}, starlark.MakeInt(r.logicalTags[i])
			}
			result["logicals"], result["logical_base_tags"] = parts, tags
		}
		return starfile.NewRecord(result), nil
	})
}

func logicalMembersBuiltin(f DatabaseFile) *starlark.Builtin {
	return starlark.NewBuiltin("logical_members", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		if f.logicalAttributes == nil || f.Description == nil || f.Description.Size() < 8 {
			return starlark.None, nil
		}
		var count [2]byte
		if _, err := starfile.ReadFullAt(f.Description, count[:], 6); err != nil {
			return nil, err
		}
		members, err := f.logicalMembers(int(binary.BigEndian.Uint16(count[:])))
		if err != nil || members == nil {
			return starlark.None, err
		}
		result := make(starlark.Tuple, len(members))
		for i, m := range members {
			selectors := make(starlark.Tuple, len(m.selectors))
			for j, ref := range m.selectors {
				selectors[j] = starfile.NewRecord(starlark.StringDict{"format": starlark.MakeInt(ref.format), "member": starlark.String(ref.name)})
			}
			result[i] = starfile.NewRecord(starlark.StringDict{"name": starlark.String(m.name), "descriptor": starlark.MakeUint64(m.descriptor),
				"attributes": m.attributes, "selectors": selectors})
		}
		return result, nil
	})
}

func triggerAccessPath(rows starlark.Indexable, desc, fields []byte) (*ibmidasd.SQLParameterIndex, error) {
	keys, _, err := catalogIndexFields(desc, fields)
	if err != nil {
		return nil, err
	}
	names := make([]starlark.String, len(keys))
	nullable := make([]bool, len(keys))
	for i, key := range keys {
		names[i] = starlark.String(textIdentifier(desc[0x360+16*i : 0x360+16*i+10]))
		nullable[i] = fields[(key.number-1)*32+8] == 2
	}
	values := make([][][]byte, 0, rows.Len())
	for i := 0; i < rows.Len(); i++ {
		row, ok := rows.Index(i).(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("ibmi trigger index: expected a column dictionary")
		}
		cells := make([][]byte, len(keys))
		for j, k := range names {
			v, found, err := row.Get(k)
			if err != nil {
				return nil, err
			}
			b, ok := v.(starlark.Bytes)
			if !found || !ok {
				return nil, fmt.Errorf("ibmi trigger index: missing %s", k)
			}
			cells[j] = []byte(b)
		}
		values = append(values, cells)
	}
	return ibmidasd.SQLTriggerAccessPath(values, nullable)
}

func logicalBindingsBuiltin(f DatabaseFile) *starlark.Builtin {
	return starlark.NewBuiltin("logical_bindings", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		if f.Description == nil || f.Description.Size() > 1<<20 {
			return starlark.None, nil
		}
		d, err := starfile.ReadAll(f.Description)
		if err != nil {
			return nil, err
		}
		bindings, _ := logicalBindings(d)
		if len(bindings) == 0 {
			return starlark.None, nil
		}
		result := make(starlark.Tuple, len(bindings)/128)
		for i := range result {
			row := bindings[i*128:]
			result[i] = starfile.NewRecord(starlark.StringDict{"file": starlark.String(textIdentifier(row[48:58])),
				"library": starlark.String(textIdentifier(row[58:68])), "format": starlark.String(textIdentifier(row[68:78])), "source": starlark.String(textIdentifier(row[78:79])), "source_file": starlark.String(textIdentifier(row[79:89])), "source_library": starlark.String(textIdentifier(row[89:99]))})
		}
		return result, nil
	})
}

func filePlacements(d *starlark.Dict) (map[string][]uint64, error) {
	out := make(map[string][]uint64, d.Len())
	for _, pair := range d.Items() {
		n, ok := starlark.AsString(pair[0])
		ids, valid := pair[1].(starlark.Tuple)
		if !ok || !valid || len(ids) == 0 {
			return nil, fmt.Errorf("ibmi save: expected a file name and tuple of placements")
		}
		values, err := programAddresses(ids)
		if err != nil {
			return nil, err
		}
		out[n] = values
	}
	return out, nil
}
func databaseSegmentValues(sections []databaseSegment) starlark.Value {
	if sections == nil {
		return starlark.None
	}
	result := make(starlark.Tuple, len(sections))
	for i, section := range sections {
		result[i] = databaseSegmentValue(section)
	}
	return result
}

func databaseSegmentValue(section databaseSegment) starlark.Value {
	tags := make(starlark.Tuple, len(section.tags))
	for i, t := range section.tags {
		tags[i] = starlark.MakeInt(t)
	}
	return starfile.NewRecord(starlark.StringDict{"address": starlark.MakeUint64(section.address), "data": &starfile.Bytes{Data: section.data}, "tags": tags})
}

func memberDirectoriesBuiltin(a *Archive) *starlark.Builtin {
	return starlark.NewBuiltin("restore_member_directories", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var lib, name string
		var logical *starlark.Dict
		var physical starlark.Tuple
		var owner, tod uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "library", &lib, "file", &name, "placement", &physical, "logical", &logical, "owner", &owner, "tod", &tod); err != nil {
			return nil, err
		}
		p, err := programAddresses(physical)
		if err != nil {
			return nil, err
		}
		l, err := filePlacements(logical)
		if err != nil {
			return nil, err
		}
		sections, err := a.restoreMemberDirectories(lib, name, p, l, owner, tod)
		if err != nil {
			return nil, err
		}
		return databaseSegmentValues(sections), nil
	})
}

func projectedFilesBuiltin(a *Archive) *starlark.Builtin {
	return starlark.NewBuiltin("restore_projected_files", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var libName string
		var physical, logical *starlark.Dict
		var library, owner, formatOwner, directoryOwner, tod, logicalOwner uint64
		var ccsid uint16
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "library_name", &libName, "physical", &physical, "logical", &logical,
			"library", &library, "owner", &owner, "format_owner", &formatOwner, "directory_owner", &directoryOwner, "tod", &tod, "ccsid?", &ccsid, "logical_owner?", &logicalOwner); err != nil {
			return nil, err
		}
		p, err := filePlacements(physical)
		if err != nil {
			return nil, err
		}
		l, err := filePlacements(logical)
		if err != nil {
			return nil, err
		}
		sections, err := a.restoreProjections(libName, p, l, library, owner, formatOwner, directoryOwner, tod, ccsid, logicalOwner)
		if err != nil {
			return nil, err
		}
		return databaseSegmentValues(sections), nil
	})
}

func programAddresses(addresses starlark.Iterable) ([]uint64, error) {
	it := addresses.Iterate()
	defer it.Done()
	var value starlark.Value
	var installed []uint64
	for it.Next(&value) {
		var addr uint64
		if err := starlark.AsInt(value, &addr); err != nil {
			return nil, err
		}
		installed = append(installed, addr)
	}
	return installed, nil
}

func primaryBuiltin(name string, object Object, binding programBinding) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var addresses starlark.Iterable
		var library, tod uint64
		var eventUnix int64
		var profile starlark.Value
		params := []any{"installed", &addresses, "library", &library, "tod", &tod, "event_unix", &eventUnix}
		if binding == qsysBinding {
			params = append(params, "profile?", &profile)
		}
		if err := starlark.UnpackArgs(name, args, kwargs, params...); err != nil {
			return nil, err
		}
		installed, err := programAddresses(addresses)
		if err != nil {
			return nil, err
		}
		var owner *uint64
		if profile != nil && profile != starlark.None {
			var value uint64
			if err := starlark.AsInt(profile, &value); err != nil {
				return nil, err
			}
			owner = &value
		}
		r, err := object.restoreProgramPrimary(installed, library, tod, time.Unix(eventUnix, 0), binding, owner)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("program-primary", r), nil
	})
}

func installedFixIndexBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("installed_fix_index", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var product starlark.Bytes
		var loads starlark.Indexable
		var address, space, owner, tod uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "product", &product, "loads", &loads, "address", &address, "space", &space, "owner", &owner, "tod", &tod); err != nil {
			return nil, err
		}
		var selectors [][]byte
		for i := 0; i < loads.Len(); i++ {
			v, ok := loads.Index(i).(starlark.Bytes)
			if !ok {
				return nil, fmt.Errorf("ibmi save: expected encoded product load selectors")
			}
			selectors = append(selectors, []byte(v))
		}
		main, aux, err := o.installedFixIndex([]byte(product), selectors, address, space, owner, tod)
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader("fix-index", main), "auxiliary": starfile.NewReader("fix-definitions", aux)}), nil
	})
}

func pairedRestoreBuiltin(name string, restore func(uint64, uint64, uint64, uint64, uint64) (storage.Reader, storage.Reader, error)) *starlark.Builtin {
	return starlark.NewBuiltin("restore_"+name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var installed, auxiliary, library, profile, tod uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "installed", &installed, "auxiliary", &auxiliary, "library", &library, "profile", &profile, "tod", &tod); err != nil {
			return nil, err
		}
		primary, aux, err := restore(installed, auxiliary, library, profile, tod)
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader(name+"-primary", primary), "auxiliary": starfile.NewReader(name+"-auxiliary", aux)}), nil
	})
}

func entryTableBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("system_entry_table", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var bindings *starlark.Dict
		var address, library, owner, created, updated uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "programs", &bindings, "address", &address, "library", &library, "owner", &owner, "created", &created, "updated", &updated); err != nil {
			return nil, err
		}
		programs := make(map[string]EntryProgram, bindings.Len())
		for _, item := range bindings.Items() {
			name, ok := starlark.AsString(item[0])
			pair, values := item[1].(starlark.Tuple)
			if !ok || !values {
				return nil, fmt.Errorf("ibmi save: expected program name and (installed address, saved primary)")
			}
			var base uint64
			var file starfile.File
			if err := starlark.UnpackPositionalArgs("system_entry_table program", pair, nil, 2, &base, &file); err != nil {
				return nil, err
			}
			programs[name] = EntryProgram{base, file}
		}
		data, tags, err := o.SystemEntryTable(programs, address, library, owner, created, updated)
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"data": starfile.NewReader("QINSEPT", bytes.NewReader(data)), "pointer_tags": starlark.Bytes(tags)}), nil
	})
}

func segmentBindings(bindings *starlark.Dict) (map[uint64]uint64, error) {
	targets := make(map[uint64]uint64, bindings.Len())
	for _, item := range bindings.Items() {
		var saved, dest uint64
		if err := starlark.AsInt(item[0], &saved); err != nil {
			return nil, err
		}
		if err := starlark.AsInt(item[1], &dest); err != nil {
			return nil, err
		}
		targets[saved] = dest
	}
	return targets, nil
}

func journalsBuiltin(a *Archive) *starlark.Builtin {
	return starlark.NewBuiltin("journals", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		defs, err := a.Journals()
		if err != nil {
			return nil, err
		}
		out := make([]starlark.Value, len(defs))
		for i, j := range defs {
			out[i] = starfile.NewRecord(starlark.StringDict{
				"name": starlark.String(j.Name), "library": starlark.String(j.Library), "owner": starlark.String(j.Owner), "public": starlark.MakeUint(uint(j.Public)),
				"message_queue": starlark.String(j.MessageQueue), "message_library": starlark.String(j.MessageLibrary), "receiver": starlark.String(j.Receiver), "receiver_library": starlark.String(j.ReceiverLibrary), "receiver_owner": starlark.String(j.ReceiverOwner), "attributes": starlark.Bytes(j.Attributes),
			})
		}
		return starlark.NewList(out), nil
	})
}

func journalPrimariesBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("initial_journal_primaries", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var roster, space starfile.File
		var targets starlark.Iterable
		var objects starlark.Tuple
		var firstStream starfile.File
		var library, owner, receiverOwner, attached, opened, first, updated uint64
		var public uint16
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "roster", &roster, "receiver_space", &space, "history", &targets, "library", &library, "owner", &owner, "receiver_owner", &receiverOwner, "public", &public, "attached", &attached, "opened", &opened, "first", &first, "updated", &updated, "objects?", &objects, "first_stream?", &firstStream); err != nil {
			return nil, err
		}
		addresses, err := programAddresses(targets)
		if err != nil {
			return nil, err
		}
		parts, err := o.initialJournalPrimaries(roster, space, addresses, library, owner, receiverOwner, public, attached, opened, first, updated, len(objects))
		if err != nil {
			return nil, err
		}
		if len(objects) != 0 {
			if firstStream == nil {
				return nil, fmt.Errorf("ibmi save: missing journal stream for file attachments")
			}
			placements, err := programAddresses(objects)
			if err != nil {
				return nil, err
			}
			s, err := starfile.ReadAll(space)
			if err != nil {
				return nil, err
			}
			data, err := starfile.ReadAll(firstStream)
			if err != nil {
				return nil, err
			}
			stream, err := appendJournalAttachments(parts[0].data, parts[1].data, s, data, placements)
			if err != nil {
				return nil, err
			}
			parts = append(parts, databaseSegment{address: addresses[1], data: stream})
		}
		return databaseSegmentValues(parts), nil
	})
}

func journalSpaceBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_journal_space", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var attributes starlark.Bytes
		var address, detached, attached uint64
		var active starfile.File
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "attributes", &attributes, "address", &address, "detached", &detached, "active_space", &active, "active_attached", &attached); err != nil {
			return nil, err
		}
		seg, err := o.journalSpace([]byte(attributes), address, detached, active, attached)
		if err != nil {
			return nil, err
		}
		return databaseSegmentValue(seg), nil
	})
}

func activeReceiverHistoryBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("start_receiver_history", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var p activeReceiverPlacement
		var job receiverRestoreJob
		var dir, stream, timeIndex uint64
		var times starlark.Tuple
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "receiver", &p.Receiver, "journal", &p.Journal, "directory", &dir, "stream", &stream, "time_index", &timeIndex, "journal_created", &p.JournalCreated, "receiver_created", &p.ReceiverCreated, "identity", &p.Identity, "system", &p.System, "job_number", &job.Number, "restore_started", &job.RestoreStarted, "save_file", &job.SaveFile, "save_library", &job.SaveLibrary, "entry_times", &times); err != nil {
			return nil, err
		}
		if len(times) != len(job.EntryTimes) {
			return nil, fmt.Errorf("ibmi save: expected four receiver restore entry times")
		}
		for i, t := range times {
			if err := starlark.AsInt(t, &job.EntryTimes[i]); err != nil {
				return nil, err
			}
		}
		sections, err := o.startReceiverHistory(p, dir, stream, timeIndex, job)
		if err != nil {
			return nil, err
		}
		return databaseSegmentValues(sections), nil
	})
}

func activeReceiverSubjectsBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("start_receiver_subjects", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var p activeReceiverPlacement
		var attachments *starlark.Dict
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "receiver", &p.Receiver, "space", &p.Space, "journal", &p.Journal, "index", &p.Index, "index_space", &p.IndexSpace, "library", &p.Library, "index_owner", &p.IndexOwner, "journal_created", &p.JournalCreated, "receiver_created", &p.ReceiverCreated, "index_created", &p.IndexCreated, "index_updated", &p.IndexUpdated, "identity", &p.Identity, "system", &p.System, "attachments?", &attachments); err != nil {
			return nil, err
		}
		var files []receiverAttachment
		if attachments != nil {
			for _, kv := range attachments.Items() {
				name, ok := starlark.AsString(kv[0])
				var first uint64
				if !ok || starlark.AsInt(kv[1], &first) != nil {
					return nil, fmt.Errorf("ibmi save: receiver attachments must map file names to first sequences")
				}
				files = append(files, receiverAttachment{File: name, Sequence: first})
			}
		}
		values, err := o.startReceiverSubjects(p, files)
		if err != nil {
			return nil, err
		}
		space := databaseSegmentValue(values.Space)
		return starfile.NewRecord(starlark.StringDict{"name": starlark.String(values.Name), "space": space, "index": starfile.NewReader("active-receiver-index", values.Index), "index_space": starfile.NewReader("active-receiver-index-space", values.IndexSpace)}), nil
	})
}

func journalReceiverIndexBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_journal_receiver_index", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var index, space, library, owner, created, updated uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "index", &index, "space", &space, "library", &library, "owner", &owner, "created", &created, "updated", &updated); err != nil {
			return nil, err
		}
		primary, aux, err := o.restoreJournalReceiverIndex(index, space, library, owner, created, updated)
		if err != nil {
			return nil, err
		}
		return starfile.NewRecord(starlark.StringDict{"primary": starfile.NewReader("receiver-index", primary), "space": starfile.NewReader("receiver-index-space", aux)}), nil
	})
}

func journalReceiverBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_journal_receiver", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var targets starlark.Iterable
		var library, owner, slot, index, restored uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "addresses", &targets, "library", &library, "owner", &owner, "journal_slot", &slot, "receiver_index", &index, "restored", &restored); err != nil {
			return nil, err
		}
		addresses, err := programAddresses(targets)
		if err != nil {
			return nil, err
		}
		sections, err := o.restoreJournalReceiver(addresses, library, owner, slot, index, restored)
		if err != nil {
			return nil, err
		}
		return databaseSegmentValues(sections), nil
	})
}

func linkedMemberStorageBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_linked_member_storage", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var bindings *starlark.Dict
		var updated uint64
		var user bool
		var indexes starlark.Tuple
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "bindings", &bindings, "restored", &updated, "user_library?", &user, "saved_indexes?", &indexes); err != nil {
			return nil, err
		}
		targets, err := segmentBindings(bindings)
		if err != nil {
			return nil, err
		}
		placed, err := programAddresses(indexes)
		if err != nil {
			return nil, err
		}
		saved := make(map[uint64]bool, len(placed))
		for _, addr := range placed {
			saved[addr] = true
		}
		h, data, aux, err := o.restoreLinkedMemberStorage(targets, updated, user, saved)
		if err != nil {
			return nil, err
		}
		result := starlark.StringDict{"primary": &starfile.Bytes{Data: h}, "data": starfile.NewReader("member-records", data), "allocation": starlark.None}
		if aux != nil {
			result["allocation"] = starfile.NewReader("member-allocation", aux)
		}
		return starfile.NewRecord(result), nil
	})
}

func memberIndexBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_member_index", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var bindings *starlark.Dict
		var restored, directoryOwner uint64
		var members starlark.Tuple
		var user bool
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "bindings", &bindings, "restored", &restored, "user_library?", &user, "sharing_members?", &members, "directory_owner?", &directoryOwner); err != nil {
			return nil, err
		}
		targets, err := segmentBindings(bindings)
		if err != nil {
			return nil, err
		}
		primary, space, offsets, err := o.restoreMemberIndex(targets, restored, user)
		if err != nil {
			return nil, err
		}
		result := starlark.StringDict{"primary": &starfile.Bytes{Data: primary}, "space": &starfile.Bytes{Data: space}, "space_tags": tagOffsets(offsets)}
		if len(o.Sections) == 3 {
			extent, err := o.restoreIndexExtent(targets[o.Sections[0].Address])
			if err != nil {
				return nil, err
			}
			result["extent"] = &starfile.Bytes{Data: extent}
		}
		if len(members) > 0 {
			users, err := programAddresses(members)
			if err != nil {
				return nil, err
			}
			directory, err := memberIndexDirectory(space, users, directoryOwner, restored)
			if err != nil {
				return nil, err
			}
			result["sharing_directory"] = &starfile.Bytes{Data: directory}
			result["sharing_tags"] = tagOffsets(pointerRows(len(users)))
		}
		return starfile.NewRecord(result), nil
	})
}

func subsystemBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_subsystem_description", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var installed, library, owner, tod uint64
		var bindings *starlark.Dict
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "installed", &installed, "library", &library, "profile", &owner, "tod", &tod, "targets", &bindings); err != nil {
			return nil, err
		}
		targets, err := segmentBindings(bindings)
		if err != nil {
			return nil, err
		}
		data, err := o.RestoreSubsystemDescription(installed, library, owner, tod, targets)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("subsystem-description", data), nil
	})
}

func authorityChangesBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("authority_changes", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
			return nil, err
		}
		changes, err := o.AuthorityChanges()
		if err != nil {
			return nil, err
		}
		rows := make([]starlark.Value, len(changes))
		for i, c := range changes {
			rows[i] = starfile.NewRecord(starlark.StringDict{
				"object": starlark.String(c.Object), "library": starlark.String(c.Library), "object_type": starlark.MakeUint(uint(c.Type)),
				"profile": starlark.String(c.Profile), "authority": starlark.MakeUint(uint(c.Authority)), "grant": starlark.Bool(c.Grant),
			})
		}
		return starlark.NewList(rows), nil
	})
}

func partitionValuesBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_partition_values", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var address, library, owner, tod uint64
		var serial, model, console string
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "installed", &address, "library", &library, "owner", &owner, "tod", &tod, "serial", &serial, "model", &model, "console", &console); err != nil {
			return nil, err
		}
		data, err := o.RestorePartitionValues(address, library, owner, tod, serial, model, console)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("system-values", data), nil
	})
}

func sqlInlineAllocations(allocations *starlark.Dict) (map[string]uint16, error) {
	if allocations == nil {
		return nil, nil
	}
	inline := make(map[string]uint16)
	for _, pair := range allocations.Items() {
		name, ok := starlark.AsString(pair[0])
		if !ok {
			return nil, fmt.Errorf("ibmi SQL layout: expected column name")
		}
		var size uint16
		if err := starlark.AsInt(pair[1], &size); err != nil {
			return nil, err
		}
		inline[name] = size
	}
	return inline, nil
}

func catalogTriggerBuiltin(p sqlTablePlacement, table, user string) *starlark.Builtin {
	return starlark.NewBuiltin("catalog_triggers", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var library, program, beforeUpdateName string
		var created, updated uint64
		var control uint16
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "library", &library, "program", &program, "created", &created, "updated", &updated, "control?", &control, "before_update_name?", &beforeUpdateName); err != nil {
			return nil, err
		}
		h, err := catalogTriggerSpace(p.file, p.triggers, p.owner, created, updated, library, table, user, program, control, beforeUpdateName)
		if err != nil {
			return nil, err
		}
		return &starfile.Bytes{Data: h}, nil
	})
}

func catalogLayoutSpec(kind string) (int, uint16, map[string]uint16) {
	switch kind {
	case "QADBXSFLD":
		return 11, 144, map[string]uint16{"DBXIDCYCLE": 3, "DBXIDORDER": 3}
	case "QADBXTRIGD":
		return 8, 64, map[string]uint16{"DBXTDDLIB": 18}
	case "QADBXTRIGC":
		return 3, 64, map[string]uint16{"DBXTCDNAME": 20}
	case "QADBERAP":
		return 22, 208, nil
	case "SYSSEQOBJ":
		return 9, 64, nil
	case "SYSJARCONT":
		return 5, 64, map[string]uint16{"JARSCHEMA": 22}
	case "SYSJAROBJ":
		return 9, 80, map[string]uint16{"JARSCHEMA": 22}
	case "SYSROUTDEP":
		return 8, 112, map[string]uint16{"SPECSCHEMA": 24}
	case "fields":
		return 34, 272, map[string]uint16{"DBITXT": 32}
	case "triggers", "QADBXTRIGB":
		return 38, 224, map[string]uint16{"DBXTBTLIB": 24}
	case "mqt":
		return 9, 64, nil
	case "type":
		return 23, 176, map[string]uint16{"TYPENAME": 24}
	case "routine":
		return 43, 592, map[string]uint16{"RTNTYPE": 9, "BODY": 8}
	default:
		return 21, 192, map[string]uint16{"SPECNAME": 30}
	}
}

func unkeyedRestoredCatalog(kind string) bool {
	return kind == "QADBXTRIGC" || kind == "QADBXTRIGD" || kind == "QADBXSFLD"
}

func unkeyedCatalog(kind string) bool {
	return kind == "SYSROUTDEP" || kind == "SYSJARCONT" || kind == "SYSJAROBJ" || unkeyedRestoredCatalog(kind)
}

// Bind the distribution constraint definitions to the installed access path
// and creation time. The source ordinals are transient restore state.
func catalogConstraintPlacementBuiltin(template []byte) *starlark.Builtin {
	return starlark.NewBuiltin("installed_constraints", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var index, created uint64
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "index", &index, "created", &created); err != nil {
			return nil, err
		}
		if index&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: invalid catalog constraint index")
		}
		h := bytes.Clone(template)
		h[0xc8] = 0xe0
		be := binary.BigEndian
		group := h[pageSize:]
		end := int(be.Uint32(group[24:]))
		if end < 128 || end > len(group) {
			return nil, fmt.Errorf("ibmi save: invalid catalog constraint extent")
		}
		kinds, err := sqlConstraintKinds(group[:end])
		if err != nil {
			return nil, err
		}
		for pos, i := 128, 0; i < len(kinds); i++ {
			size := int(be.Uint32(group[pos:]))
			entry := group[pos : pos+size]
			pos += size
			if size < 0x38 {
				return nil, fmt.Errorf("ibmi save: truncated catalog constraint")
			}
			switch kinds[i] {
			case 0xd7c9:
				if index == 0 {
					return nil, fmt.Errorf("ibmi save: missing primary constraint index")
				}
				be.PutUint16(entry[41:], uint16(index>>24))
			case 0xc3d5:
				be.PutUint64(entry[13:], created)
			default:
				return nil, fmt.Errorf("ibmi save: unsupported SQL catalog constraint")
			}
			be.PutUint64(entry[21:], created)
			entry[0x36] = 0
		}
		return &starfile.Bytes{Data: h}, nil
	})
}

func tagOffsets(offsets []int) *starlark.List {
	tags := make([]starlark.Value, len(offsets))
	for i, pos := range offsets {
		tags[i] = starlark.MakeInt(pos)
	}
	return starlark.NewList(tags)
}

func memberFields(m restoredMember) starlark.StringDict {
	return starlark.StringDict{
		"raw_name": starlark.Bytes(m.name), "descriptor": &starfile.Bytes{Data: m.descriptor},
		"space": &starfile.Bytes{Data: m.space}, "space_tags": tagOffsets(m.spaceTags),
		"storage": &starfile.Bytes{Data: m.storage}, "data": starfile.NewReader("member records", m.data),
		"stored_pages": starlark.MakeInt(m.storedPages),
	}
}

func ifsStreamBuiltin(entry IFSEntry) *starlark.Builtin {
	return starlark.NewBuiltin("restore_stream", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var link starlark.Bytes
		var s IFSStreamBindings
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "link", &link, "owner", &s.Owner, "vnode_generation", &s.VNodeGeneration, "vnode", &s.VNode,
			"message", &s.Message, "restore_started", &s.RestoreStarted); err != nil {
			return nil, err
		}
		data, err := entry.RestoreStream([]byte(link), s)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader(entry.Path, data), nil
	})
}

func ifsLinkBuiltin(entry IFSEntry) *starlark.Builtin {
	return starlark.NewBuiltin("restore_link", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var target IFSLinkPlacement
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "stream", &target.Stream, "slot", &target.Slot, "filesystem", &target.Filesystem,
			"file_number", &target.FileNumber, "restored", &target.Restored, "link_created", &target.Created); err != nil {
			return nil, err
		}
		record, err := entry.RestoreLink(target)
		if err != nil {
			return nil, err
		}
		return starlark.Bytes(record), nil
	})
}

func exitRegistryBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_exit_registry", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var installed, library, owner, tod uint64
		var spaceDict, programDict *starlark.Dict
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "installed", &installed, "library", &library, "owner", &owner, "tod", &tod, "spaces", &spaceDict, "programs", &programDict); err != nil {
			return nil, err
		}
		maps := []map[string]uint64{{}, {}}
		for i, d := range []*starlark.Dict{spaceDict, programDict} {
			for _, kv := range d.Items() {
				name, ok := starlark.AsString(kv[0])
				var addr uint64
				if !ok {
					return nil, fmt.Errorf("expected an IBM object name")
				}
				if err := starlark.AsInt(kv[1], &addr); err != nil {
					return nil, err
				}
				maps[i][name] = addr
			}
		}
		data, tags, err := o.RestoreExitRegistry(installed, library, owner, tod, maps[0], maps[1])
		if err != nil {
			return nil, err
		}
		offsets := make([]starlark.Value, len(tags))
		for i, at := range tags {
			offsets[i] = starlark.MakeInt(at)
		}
		return starfile.NewRecord(starlark.StringDict{"data": &starfile.Bytes{Data: data}, "tags": starlark.NewList(offsets)}), nil
	})
}

func dataSpaceBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_data_space", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var installed, library, profile, tod uint64
		var qualifier starlark.Bytes
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "installed", &installed, "library", &library, "profile", &profile, "tod", &tod, "product_library?", &qualifier); err != nil {
			return nil, err
		}
		var r storage.Reader
		var err error
		if qualifier != "" {
			r, err = o.RestoreProductDefinition(installed, library, profile, tod, []byte(qualifier))
		} else {
			r, err = o.RestoreDataSpace(installed, library, profile, tod)
		}
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("data-space", r), nil
	})
}

var objectMethods = map[string]func(Object) *starlark.Builtin{
	"restore_member_data":            memberDataBuiltin,
	"installed_fix_index":            installedFixIndexBuiltin,
	"initial_journal_primaries":      journalPrimariesBuiltin,
	"restore_journal_space":          journalSpaceBuiltin,
	"start_receiver_history":         activeReceiverHistoryBuiltin,
	"start_receiver_subjects":        activeReceiverSubjectsBuiltin,
	"restore_journal_receiver_index": journalReceiverIndexBuiltin,
	"restore_journal_receiver":       journalReceiverBuiltin,
	"restore_linked_member_storage":  linkedMemberStorageBuiltin,
	"restore_member_index":           memberIndexBuiltin,
	"restore_exit_registry":          exitRegistryBuiltin,
	"restore_partition_values":       partitionValuesBuiltin,
	"authority_changes":              authorityChangesBuiltin,
	"system_entry_table":             entryTableBuiltin,
	"restore_data_space":             dataSpaceBuiltin,
	"restore_subsystem_description":  subsystemBuiltin,
}

var databaseMethods = map[string]func(DatabaseFile, []DatabaseFile, []Object) *starlark.Builtin{
	"logical_members": func(f DatabaseFile, files []DatabaseFile, objects []Object) *starlark.Builtin {
		return logicalMembersBuiltin(f)
	},
	"logical_bindings": func(f DatabaseFile, files []DatabaseFile, objects []Object) *starlark.Builtin {
		return logicalBindingsBuiltin(f)
	},
	"resident_sql_rows": func(f DatabaseFile, files []DatabaseFile, objects []Object) *starlark.Builtin {
		return residentSQLRowsBuiltin(f)
	},
}

var archiveMethods = map[string]func(*Archive) *starlark.Builtin{
	"save_files":                 saveFilesBuiltin,
	"journals":                   journalsBuiltin,
	"document_entries":           documentEntriesBuiltin,
	"restore_shared_file_pair":   func(a *Archive) *starlark.Builtin { return sharedFilesBuiltin(a, true) },
	"restore_shared_files":       func(a *Archive) *starlark.Builtin { return sharedFilesBuiltin(a, false) },
	"restore_projected_files":    projectedFilesBuiltin,
	"restore_member_directories": memberDirectoriesBuiltin,
}

func memberDataBuiltin(o Object) *starlark.Builtin {
	return starlark.NewBuiltin("restore_member_data", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var primary uint64
		section := 1
		if err := starlark.UnpackArgs(b.Name(), args, kwargs, "primary", &primary, "section?", &section); err != nil {
			return nil, err
		}
		data, err := o.RestoreMemberSection(section, primary)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("member-data", data), nil
	})
}
