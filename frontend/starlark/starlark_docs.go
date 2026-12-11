package starlarkfrontend

import (
	"bytes"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	binaryapi "github.com/tinyrange/trex/binary"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// standardLibraryDocumentation validates and renders the embedded Starlark API
// reference without creating extracted source or intermediate files.
func standardLibraryDocumentation() ([]byte, error) {
	var modules []string
	err := fs.WalkDir(standardLibrary, "stdlib", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(name, ".star") {
			modules = append(modules, strings.TrimPrefix(name, "stdlib/"))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(modules)

	thread, _, err := newStarlarkRuntime("-")
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	output.WriteString("# trex Starlark Standard Library\n\n")
	for _, modulePath := range modules {
		sourcePath := "stdlib/" + modulePath
		source, err := fs.ReadFile(standardLibrary, sourcePath)
		if err != nil {
			return nil, err
		}
		file, err := syntax.Parse(sourcePath, source, 0)
		if err != nil {
			return nil, err
		}
		if len(file.Stmts) == 0 {
			return nil, fmt.Errorf("%s: missing module docstring", modulePath)
		}
		doc, ok := starlarkModuleDocstring(file.Stmts[0])
		if !ok {
			return nil, fmt.Errorf("%s: missing module docstring", modulePath)
		}
		globals, err := thread.Load(thread, stdlibLabelForPath(modulePath))
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&output, "## `%s`\n\n%s\n\n", modulePath, strings.TrimSpace(doc))
		var names []string
		for name, value := range globals {
			if _, ok := value.(*starlark.Function); ok && !strings.HasPrefix(name, "_") && !strings.HasPrefix(name, "test_") && !strings.HasPrefix(name, "fixture_") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			function := globals[name].(*starlark.Function)
			doc := strings.TrimSpace(function.Doc())
			if doc == "" {
				return nil, fmt.Errorf("%s: public function %s has no docstring", modulePath, name)
			}
			fmt.Fprintf(&output, "### `%s`\n\n%s\n\n", name, doc)
		}
	}
	if err := writeNativeStarlarkDocumentation(&output); err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(output.Bytes(), "\n"), '\n'), nil
}

var nativeStarlarkTypes = map[string][]string{
	"mbr":             {"partition(filesystem, bootable=False, type=7, start_lba=2048) (builder)", "partitions(primary, logical=[], extended_type=0x05) (builder)", "partitions (parsed metadata with index, type, bootable, start_lba, sectors, offset, size, file, logical, ebr_lba)", "files (parsed)", "disk_signature (parsed)"},
	"tn3270_client":   {"feed(data, raise_error=True)", "type(text)", "key(text)", "screen()", "screens()", "screenshot()", "records", "locked", "error"},
	"scs.repository":  {"empty()", "checkout(name)", "checkout_git(revision='HEAD', catalog='git')", "clone(url, catalog='git', max_pack_bytes=256MiB, max_native_bytes=512GiB)", "git_refs(catalog='git')", "refs()", "checkpoint()", "file()", "close()"},
	"workspace":       {"open_file(path)", "read_file(path, line_start=None, line_end=None, output_limit=None)", "write_file(path, content)", "replace(path, old, new)", "list_dir(path)", "stat(path)", "glob(pattern)", "search(pattern, ...)", "mkdir(path)", "rename(old, new)", "delete(path)", "chmod(path, mode)", "symlink(path, target)", "readlink(path)", "readonly()", "view()", "fork()", "snapshot()", "publish(name)"},
	"file":            {"size", "read()", "bytes(offset=0, size=remaining)", "binary(offset=0, size=remaining)", "hex(offset=0, size=remaining)", "slice(offset=0, size=remaining)", "splice(offset, remove, value)"},
	"unix_filesystem": {"mkdir(path, mode=0o755, mtime=None)", "write(path, data, mode=0o644, mtime=None)", "find(path)", "stat(path)", "remove(path)"},
	"unix_stat":       {"size", "mode", "directory", "mtime"},
	"shell_result":    {"status", "steps", "stdout", "stderr"},

	"protobuf_schema":          {"message(name)", "method(name)"},
	"protobuf_message":         {"name", "encode(fields)", "decode(data)"},
	"protobuf_method":          {"name", "input", "output", "client_streaming", "server_streaming"},
	"database.ese":             {"info", "tables", "rows(table, maximum=100000)", "index_entries(table, index, maximum=100000)", "verify()"},
	"auto":                     {"name", "metadata", "summary", "file", "files", "find(path)", "page(offset=0, limit=100)", "plans", "bytes(offset=0, size=remaining)", "slice(offset=0, size=remaining)"},
	"windows.signing_identity": {"certificate (DER bytes; private key is not exposed)"},
	"crypto.hasher":            {"reset()", "sum()", "update(value)"},
	"emulator.plugin":          {"install(machine)", "name", "state"},
	"emulator.machine":         {"architecture", "pointer_size", "entry", "stack", "imports", "modules", "mappings", "run(entry=None, instruction_limit=current, until=None)", "call(address, args=[])", "call_export(name, args=[])", "get_register(name)", "set_register(name, value)", "read(address, size)", "write(address, value)", "allocate(size=0, value=None, address=None, alignment=16, name='allocation', readable=True, writable=True, executable=False)", "free(address)", "load_module(image, name)", "hook(callback, module='', name='', ordinal=0, address=0, argc=0, convention='win64')", "provide_export(callback=None, module, name|ordinal, argc=0, convention='win64', value=None, writable=True)", "provide_exports(callback, module, signatures, convention='stdcall')", "imports_named(names)", "resolve_export(module, name='', ordinal=0)", "use(plugins)", "segment_base(segment)", "read_cstring(address, maximum=32KiB, encoding='ascii')", "read_cbytes(address, maximum=32KiB, require_terminator=True, unit_width=1)", "invoke(address, args=[])", "read_pointer(address)", "write_pointer(address, value)", "protect(address, size, readable=True, writable=False, executable=False)", "snapshot()", "profile(limit=256, reset=False, calls=None)", "local_unwind(frame, target)", "transfer(address, stack_pointer=current_rsp)", "arguments(count)", "stop(reason, detail='', value=None)"},
	"compiledModule":           {"ok", "diagnostic", "binary", "outputs (immutable dict of virtual output names to bytes)"},
	"ar":                       {"entries", "files", "find(name, occurrence=0)"},
	"ar_entry":                 {"binary", "bytes", "gid", "hex", "mode", "mtime", "name", "read", "size", "slice", "uid"},
	"block_device":             {"capabilities", "commit()", "extents(offset, length)", "flush()", "geometry", "read(offset, size)", "size", "snapshot()", "stats", "trim(offset, length)", "write(offset, value)", "zero(offset, length)"},
	"binary.builder":           {"align(alignment, fill=0)", "append(value)", "bytes()", "file()", "patch(offset, value)", "reserve(size, fill=0)", "size"},
	"binary.cursor":            {"align(alignment)", "bytes(size)", "offset", "remaining", "seek(offset)", "skip(size)"},
	"binary.layout":            {"decode(source, offset=0)", "encode(values)", "size"},
	"binary.xml_document":      {"bytes(maximum=16MiB)", "root", "with_root(root)"},
	"binary.xml_node":          {"attribute(name, default=None, namespace='')", "attributes", "bytes(maximum=16MiB)", "child(name, namespace='')", "children", "children_named(name, namespace='')", "direct_text", "name", "namespace", "prefix", "qualified_name", "select_descendants(names, namespace='', include_self=False, maximum=1048576)", "text", "with_children(children)", "with_text(text)"},
	"byte_view":                {"bytes(offset=0, size=remaining)", "compare(other, signed=False, exact=False)", "find(needle, start=0, end=size)", "find_all(needle, start=0, end=size, limit=1M)", "find_indices(needles, start=0, end=size)", "size", "slice(offset=0, size=remaining)"},
	"tcp_bridge":               {"close()", "port"},
	"vmm_switch":               {"https_client()"},
	"guest_https_client":       {"close()", "request()"},
	"web_tn5250":               {"sync(status='')", "wait(seconds)", "close()", "url"},
	"telnet_tn5250":            {"sync()", "trace(after=0)", "close()", "address", "clients"},
	"byte_channel":             {"close()", "name", "read(size, maximum=8MiB)", "read_available(maximum=64KiB)", "read_some(maximum=64KiB, timeout=30)", "write(value)", "write_available(value)", "write_capacity()"},
	"packet_tcp":               {"start(now=0)", "input(packet, now=0)", "poll(now=0)", "write(data)", "read(maximum=65535)", "close()", "state", "error", "eof"},
	"terminal5250":             {"feed(data)", "apply(data)", "key(aid)", "input(aid)", "ready_for_input", "set_field(index, value)", "set_cursor(row, column)", "set_lenient(enabled)", "reset()", "rows", "cursor", "records", "last_record", "fields", "skipped", "skip_error"},
	"clock.read_profiler":      {"file(source, label)", "reset()", "snapshot(limit=100)"},
	"clock.profiler":           {"counter(name, amount=1)", "measure(name, function, *args, **kwargs)", "report(minimum_coverage=0.95)", "snapshot()", "span(name)"},
	"clock.span":               {"end() -> elapsed seconds"},
	"directory":                {"path_index(lower=False, include_empty=True)", "path_names(lower=False, include_empty=True, readonly=False)", "fat_short_path(name)", "files", "find(path)", "list_dir(path)", "get_security(name)", "mkdir(name)", "remove(name)", "set_attributes(name, readonly=False, hidden=False, system=False, archive=False)", "set_reparse(name, tag, data)", "set_security(name, descriptor)", "write(name, value)"},
	"emulator.execution":       {"close()", "closed", "done", "run(instruction_limit=0)"},
	"emulator.x86":             {"accelerate_loop(address, pattern=None, size=0, digest=None, normalize_relative=False, maximum_instructions=1Mi)", "accelerate_region(entry, start, size, digest, reenter=False, maximum_instructions=1Mi)", "accelerate_runtime_region(anchor, size, digest, entry_offset=0, anchor_mask=None, name='runtime executable region', normalize_relative=True, reenter=False, maximum_instructions=1Mi)", "allocate(size=0, value=None, address=None, alignment=16, name='plugin', readable=True, writable=True, executable=False)", "call(address, args=[], registers={})", "call_export(name, args=[], registers={})", "call_trace(reset=False)", "checkpoint()", "code_trace(watch, reset=False)", "configure_call_trace(enabled=True, limit=unchanged, start=0, size=0, reset=True)", "configure_trace(enabled=True, limit=unchanged, reset=True)", "entry", "free(address)", "get_register(name)", "hook(...) and use(plugins)", "imports", "invoke(address, args=[], registers={})", "load_module(image, name)", "mappings", "memory_writes(watch, reset=False)", "modules", "override(callback, module, name|ordinal, wrap=False)", "profile(limit=256, reset=False)", "protect(address, size, readable=True, writable=False, executable=False)", "provide_export(callback=None, module, name|ordinal, argc=0, convention='stdcall', value=None, writable=True)", "read_cbytes(address, maximum=32KiB, require_terminator=True, unit_width=1)", "restore(checkpoint)", "rewrite(address, pattern=None, size=0, digest=None, callback, name='inline rewrite', normalize_relative=False)", "run()", "set_register(name, value)", "snapshot()", "spawn(address, args=[], registers={})", "stack", "stop(reason, detail='')", "transfer(address, esp=None, ebp=None, return_address=None)", "transform(anchor, size, digest, callback, anchor_mask=None, name='runtime transformation', normalize_relative=True)", "u32_multiply_accumulate(destination, source, count, scalar, carry=0, subtract=False)", "watch_code(address, size, limit=4096, stack_bytes=0, captures={})", "watch_memory(address, size, limit=4096)"},
	"arm_goldfish_machine":     {"close()", "key(code, down)", "read_ram(address, size)", "registers()", "run(steps)", "screenshot()", "serial()"},
	"ip24_machine":             {"attach_disk(target, device)", "break_at(address)", "checkpoint()", "clear_breaks()", "close()", "graphics()", "key(key, down=True)", "load_executable(file, args=[], env=[])", "mouse(dx, dy, buttons=0)", "read(address, size)", "read_effective(address, size)", "read_pixel(x, y)", "registers()", "run(budget, stop_on_exception=False, exception_codes=[])", "screenshot()", "serial()"},
	"ip24_checkpoint":          {"restore() -> ip24_machine"},
	"ip12_machine":             {"attach_disk(target, device)", "break_at(address)", "clear_breaks()", "close()", "graphics()", "key_code(code, down=True)", "load_executable(file, args=[], env=[])", "mouse(dx, dy, buttons=0)", "read(address, size)", "read_effective(address, size)", "registers()", "run(budget, stop_on_exception=False)", "screenshot()", "serial()"},
	"r3000_machine":            {"attach_disk(target, device)", "break_at(address)", "clear_breaks()", "clear_watch()", "close()", "key(key, down=True)", "mop_status()", "read(address, size)", "read_effective(address, size)", "registers()", "run(budget, stop_on_exception=False)", "screenshot()", "serial(port=1)", "serve_mop(name, file)", "step()", "type(text)", "watch_write(address, size, nonzero=False)"},
	"gdb":                      {"address_space(page_table, kind='user')", "architecture", "breakpoint(address, kind='hardware', size=1, timeout=30)", "close()", "continue(timeout=30)", "current_thread(timeout=30)", "features", "generation", "interrupt(timeout=30)", "monitor(command, timeout=30)", "packet(payload, timeout=30)", "read_memory(address, size, timeout=30)", "read_register(name, timeout=30)", "registers(timeout=30)", "running", "search_memory(address, size, pattern, limit=256, timeout=30)", "select_thread(thread, general=True, execution=True, timeout=30)", "step(timeout=30)", "threads(timeout=30)", "wait(timeout=30)", "watchpoint(address, size, access='write', timeout=30)", "with_register(name, value, callback)", "with_state(registers, memory, callback, timeout=30)", "write_memory(address, data, timeout=30)", "write_register(name, value, timeout=30)"},
	"gdb_address_space":        {"generation", "kind", "page_table", "read_memory(address, size, timeout=30)"},
	"gdb_point":                {"address", "kind", "remove(timeout=30)", "removed", "size", "with_disabled(callback, timeout=30)"},
	"installer":                {"container", "files", "find(path)", "format", "installscript", "offset", "payload", "plan(locations={}, variables={}, components=None, local_files=None, ranges=None)", "size"},
	"installscript":            {"blocks", "callbacks", "calls", "effects", "evaluate(entry='application', strings={}, numbers={}, profiles={}, maximum_steps=200000, maximum_depth=64)", "find_function(name)", "functions", "strings"},
	"installshield":            {"components", "entries", "files", "find(path)", "groups", "shortcuts", "version"},
	"nbd_server":               {"close()", "export_name", "serve(channel)", "stats"},
	"qemu_acpi_table":          {"file", "name", "properties"},
	"qemu_chardev":             {"name", "properties"},
	"qemu_device":              {"name", "properties"},
	"qemu_netdev":              {"name", "properties"},
	"qemu_option":              {"name", "properties"},
	"qemu.v1":                  {"block_stats()", "capabilities", "checkpoint(maximum=512MiB, timeout=30)", "hmp(command, timeout=30)", "process", "qmp(command, arguments={}, timeout=30)", "qmp_schema(timeout=30)", "restore_checkpoint(source, timeout=30)"},
	"sfp":                      {"archive_size", "data_offset", "entries", "files", "find(path)", "package_label", "version"},
	"sfp_entry":                {"binary", "bytes", "created_time", "entry_type", "file_length", "flags", "hex", "modified_time", "name", "parent", "path", "payload_offset", "read", "record_offset", "size", "slice", "stored_size"},
	"tar":                      {"entries", "files", "find(path, occurrence=0)"},
	"tar_entry":                {"binary", "bytes", "entry_type", "gid", "gname", "hex", "link", "mode", "mtime", "name", "path", "read", "size", "slice", "stored_size", "uid", "uname"},
	"video_recording":          {"stop() -> file or None", "close()", "stats"},
	"vm":                       {"backend_id", "capabilities", "channel(name, timeout=30)", "chord(keys)", "debugger(protocol, create=False, paused=False, timeout=30)", "detach()", "extension(name)", "has_capability(name)", "key(key, down=True)", "next_event(timeout=-1)", "pause(timeout=30)", "pointer(x=0, y=0, absolute=False, buttons=[], wheel=0)", "powerdown(timeout=30)", "replace_media(name, source, timeout=30)", "resize(width, height, timeout=60)", "resize_ready", "reset(timeout=30)", "result", "resume(timeout=30)", "running", "record(width=1440, height=900, fps=30, maximum=64MiB, duration=600, lossless=False)", "screenshot(format='png', timeout=30)", "send_keys(keys)", "send_text(text)", "shutdown(timeout=30, force=True, force_timeout=10)", "status", "stop(timeout=30)", "tap(key)", "type_and_enter(text, enter='enter')", "wait(timeout=-1)"},
	"vmm_backend":              {"accelerator", "block_transport", "capabilities", "id", "machine"},
	"vmm_channel":              {"kind", "name", "required"},
	"vmm_disk":                 {"bus", "chs", "device", "media", "name", "read_only", "required", "snapshot", "unit"},
	"vmm_display":              {"mode", "required"},
	"vmm_linux_boot":           {"kernel", "initramfs", "command_line"},
	"vmm_arm64_runtime":        {"memory_base", "memory_size", "disks", "epoch_microseconds", "read_memory", "write_memory", "protect_memory", "counter", "irq", "read_register", "write_register", "emit", "device"},
	"vmm_arm64_boot":           {"image", "address", "entry", "memory_base", "nvram", "read_only_address", "read_only_size"},
	"vmm_machine":              {"boot", "platform", "architecture", "channels", "cpus", "disks", "display", "memory", "networks", "required_capabilities", "start_paused"},
	"vmm_network":              {"kind", "name", "required"},
	"windows.kd":               {"breakin()", "breakpoint(address, timeout=30)", "close()", "context(timeout=30)", "continue(status=0x10002, timeout=30)", "file_io(handler=None)", "next_event(timeout=-1)", "packet(kind, payload, packet_id=None, timeout=30)", "read_physical(address, size, timeout=30)", "read_virtual(address, size, timeout=30)", "request(api, processor=-1, arguments={}, data=b'', timeout=30)", "set_context(raw, edi=None, esi=None, ebx=None, edx=None, ecx=None, eax=None, ebp=None, eip=None, eflags=None, esp=None, timeout=30)", "write_physical(address, data, timeout=30)", "write_virtual(address, data, timeout=30)"},
	"windows.kd_early":         {"breakin()", "close()", "context(processor=0)", "continue(status=0x10002)", "poll()", "read_virtual(address, size, processor=0)", "reply_prompt(data)", "request(api, processor=0, arg0=0, arg1=0, arg2=0, data=b'')", "set_context(context, pc=None, processor=0)", "stopped", "write_virtual(address, data, processor=0)"},
	"windows.kd_breakpoint":    {"address", "handle", "remove(timeout=30)", "removed"},
	"windows.pe":               {"api_set_extension", "codeview", "defender_definition", "data", "strings", "delay_imports", "disasm(rva, size=256)", "exports", "imports", "info", "messages", "patch(rva, data, update_checksum=True)", "pointer_string_tables(suffix='', minimum=2, maximum=260)", "read(rva, size)", "resources", "resource_files()", "sections", "typelibs", "version", "with_resources(resources)"},
	"windows.pdb":              {"age", "dbi_age", "guid", "nearest(rva)", "signature", "symbols"},
	"windows.pdb_symbol":       {"kind", "name", "rva"},
	"windows.memory_image":     {"read(address, size)", "probe(address, size)", "view(address, size)", "ranges", "address_space(directory_table_base, pae=False)"},
	"windows.address_space":    {"read(address, size)", "probe(address, size)", "view(address, size)", "translate(address)", "directory_table_base", "pae"},
}

var nativeStarlarkSignatures = map[string]string{
	"binary.ibmi_ifs_directory_link_table":   "binary.ibmi_ifs_directory_link_table(directory, parent, entries) -> file",
	"binary.ibmi_ifs_root_index":             "binary.ibmi_ifs_root_index(address, owner, library, created, updated, scan, roots) -> file",
	"binary.ibmi_ifs_system_root":            "binary.ibmi_ifs_system_root(address, owner, filesystem, created, entries, name='QP0DSystem Root') -> file",
	"binary.ibmi_ifs_directory_link":         "binary.ibmi_ifs_directory_link(name, address, slot, filesystem, file_number, children, created, changed, modified, accessed, mode=0, entries=0) -> bytes",
	"binary.ibmi_ifs_directory":              "binary.ibmi_ifs_directory(link, entries, owner, journal, vnode, public) -> file",
	"binary.ibmi_ifs_stream":                 "binary.ibmi_ifs_stream(name, address, slot, filesystem, owner, created, file_number, mode, ccsid, data) -> record",
	"binary.ibmi_profile_table":              "binary.ibmi_profile_table(address, space, owner, library, created, updated, records) -> record",
	"binary.ibmi_document_index":             "binary.ibmi_document_index(name, address, space, owner, library, created, updated, entries) -> record",
	"binary.ibmi_bind_journal_subject":       "binary.ibmi_bind_journal_subject(primary, journal, subject) -> file",
	"binary.ibmi_document_identity":          "binary.ibmi_document_identity(tod) -> record",
	"binary.ibmi_sql_record_format":          "binary.ibmi_sql_record_format(ddl, name, file, definition_ccsid=65535, format_flags=2) -> file",
	"binary.ibmi_sql_parameter_rows":         "binary.ibmi_sql_parameter_rows(declarations, storage=0, with_index=False, with_routine_arguments=False) -> record",
	"binary.ibmi_sql_routine_columns":        "binary.ibmi_sql_routine_columns(declarations, definer, sql_path, created) -> list[dict]",
	"binary.ibmi_sql_routine_dependencies":   "binary.ibmi_sql_routine_dependencies(declarations) -> list[dict]",
	"binary.xcoff64_executable":              "binary.xcoff64_executable(text, entry, imports) -> file",
	"binary.ibmi_sql_rowid_columns":          "binary.ibmi_sql_rowid_columns(declaration, definer, defined) -> dict",
	"binary.ibmi_sql_trigger_columns":        "binary.ibmi_sql_trigger_columns(space, library, table, sql_name='') -> list[dict]",
	"binary.ibmi_sql_field_index":            "binary.ibmi_sql_field_index(records) -> record",
	"binary.ibmi_sql_table_field_columns":    "binary.ibmi_sql_table_field_columns(format, library, table, owner, sql_name='', attribute='TB') -> list[dict]",
	"binary.ibmi_output_queue":               "binary.ibmi_output_queue(raw_name, attributes, address, space, owner, library, created, updated) -> record",
	"binary.ibmi_job_queue":                  "binary.ibmi_job_queue(raw_name, public, address, space, owner, library, created, updated) -> record",
	"binary.ibmi_bootstrap_machine_context":  "binary.ibmi_bootstrap_machine_context(entries, updated) -> file",
	"binary.ibmi_profile_insert_buffer":      "binary.ibmi_profile_insert_buffer(profile, entries) -> file",
	"binary.ibmi_journal_recovery_table":     "binary.ibmi_journal_recovery_table(active_receivers) -> file",
	"binary.ibmi_journal_stream_headers":     "binary.ibmi_journal_stream_headers(headers, written) -> bytes",
	"binary.ibmi_profile_uid_nodes":          "binary.ibmi_profile_uid_nodes(profiles) -> file",
	"binary.ibmi_place_normal_extents":       "binary.ibmi_place_normal_extents(unit_frames, sizes, allocated=()) -> list[int]",
	"binary.ibmi_tagged_headers":             "binary.ibmi_tagged_headers(headers, pointer_offsets) -> bytes",
	"binary.ibmi_component_entry":            "binary.ibmi_component_entry(key, attributes, control, extents, flags) -> bytes",
	"binary.ibmi_new_free_space_map":         "binary.ibmi_new_free_space_map(unit_frames, segment_pages, allocated=()) -> file",
	"binary.ibmi_library_entry":              "binary.ibmi_library_entry(object_type, raw_name, address) -> bytes",
	"binary.ibmi_machine_context_nodes":      "binary.ibmi_machine_context_nodes(entries, segment_pages) -> file",
	"binary.ibmi_reserve_permanent_ordinals": "binary.ibmi_reserve_permanent_ordinals(initial, ordinary, large) -> bytes",
	"binary.ibmi_populate_profile_index":     "binary.ibmi_populate_profile_index(empty, growth, records) -> record",
	"binary.ibmi_profile_index_nodes":        "binary.ibmi_profile_index_nodes(records) -> file",
	"binary.ibmi_new_library_index":          "binary.ibmi_new_library_index(segment, segment_pages, entries) -> record",
	"binary.ibmi_new_component_directory":    "binary.ibmi_new_component_directory(segment, index_segment, first_frame, source) -> record",
	"binary.ibmi_new_component_leaf":         "binary.ibmi_new_component_leaf(segment, previous, header_flags, header_count, entries) -> bytes",
	"binary.ibmi_component_leaf":             "binary.ibmi_component_leaf(source) -> dict",
	"binary.ibmi_procedures":                 "binary.ibmi_procedures(source, name, maximum_matches=64, maximum_bytes=67108864) -> list[record]",
	"binary.ibmi_dasd_index":                 "binary.ibmi_dasd_index(source, ranges, maximum_pages=1048576, format='virtual') -> record",
	"binary.ibmi_lid_directory":              "binary.ibmi_lid_directory(source, offset=0, maximum_entries=4096) -> list[dict]",
	"binary.zeros":                           "binary.zeros(size) -> read-only file",
	"archive.appx":                           "archive.appx(file) -> {kind, identity, full_name, family_name, entries, files, packages}",
	"archive.crx":                            "archive.crx(file) -> record(id, version, files, entries)",
	"binary.software_update_catalog":         "binary.software_update_catalog(source) -> list",
	"binary.software_update_distribution":    "binary.software_update_distribution(source) -> dict",
	"tn3270.client":                          "tn3270.client() -> tn3270_client",

	"emulator.shell.filesystem":    "emulator.shell.filesystem(maximum=64MiB) -> unix_filesystem",
	"emulator.s390":                "emulator.s390(memory=64MiB, cpus=1, mips=50, start='', idle_skip=True, architecture='esa390') -> s390_machine",
	"emulator.pdp10":               "emulator.pdp10(pack, secondary=None) -> record",
	"emulator.pdp11":               "emulator.pdp11(disks) -> record",
	"emulator.vax":                 "emulator.vax(disc, memory=16MiB, writable=False, boot_flags=0, switch=None, mac=\"\", vmb=None, todr=0x10000000) -> record",
	"emulator.arm_goldfish":        "emulator.arm_goldfish(kernel, initrd, banks, memory=128MiB, command_line=\"\", page_size=2048, spare_size=64, pages_per_block=64) -> arm_goldfish_machine",
	"emulator.goldfish_nand_image": "emulator.goldfish_nand_image(capacity, factory=None, page_size=2048, spare_size=64, pages_per_block=64) -> file",
	"emulator.ip24":                "emulator.ip24(rom=None, newport=False) -> ip24_machine",
	"emulator.ip12":                "emulator.ip12(memory=32MiB, rom=None) -> ip12_machine",
	"emulator.r3000":               "emulator.r3000(rom, memory=64MiB, nvram=None, station_id=None, start='') -> r3000_machine",
	"emulator.power":               "emulator.power(memory=256MiB, cpus=1, mips=100, pvr=0, extensions=None) -> power_machine",
	"emulator.shell.run":           "emulator.shell.run(files, source, dir='/', env={}, args=[], commands={}, executable=None, stdin=b'', name='shell', max_steps=100000, maximum_output=8MiB, timeout=120) -> shell_result",
	"emulator.shell.date":          "emulator.shell.date(epoch) -> shell_command",
	"emulator.shell.uname":         "emulator.shell.uname() -> shell_command",
	"emulator.linux":               "emulator.linux(max_instructions=10000000) -> shell_command",
	"renvo.compiler":               "renvo.compiler(target, arena_size=32MiB) -> shell_command",
	"renvo.linker":                 "renvo.linker(target, arena_size=32MiB) -> shell_command",
	"renvo.archiver":               "renvo.archiver(index=False) -> shell_command",
	"renvo.headers":                "renvo.headers() -> directory",

	"vm.record":                         "vm.record(width=1440, height=900, fps=30, maximum=64MiB, duration=600, lossless=False, output=None) -> video_recording",
	"channel.extension":                 "channel.extension(channel, timeout=5) -> extension",
	"channel.extension_protocol":        "channel.extension_protocol() -> string",
	"channel.stdout_pipe":               "channel.stdout_pipe() -> byte_channel",
	"channel.expose_tcp":                "channel.expose_tcp(channel, port=0) -> tcp_bridge",
	"channel.serve_tn5250":              "channel.serve_tn5250(terminal, address='127.0.0.1:0', public=False, notes='') -> web_tn5250",
	"channel.serve_tn5250_telnet":       "channel.serve_tn5250_telnet(terminal, address='127.0.0.1:0', public=False) -> telnet_tn5250",
	"channel.memory_pair":               "channel.memory_pair(maximum=1MiB) -> (byte_channel, byte_channel)",
	"channel.tcp_ipv4":                  "channel.tcp_ipv4(local, remote, local_port, remote_port, sequence=1, mtu=1024) -> packet_tcp",
	"channel.tn5250":                    "channel.tn5250(terminal_type='IBM-3179-2', environment={}) -> terminal5250",
	"bytes_concat":                      "bytes_concat(parts) -> bytes",
	"digest":                            "digest(value, algorithm='sha256') -> bytes",
	"digest_many":                       "digest_many(values, algorithm='sha256', workers=4, while_running=None) -> list[bytes]",
	"directory":                         "directory() -> directory",
	"error":                             "error(message)",
	"help":                              "help(value=None) -> None",
	"json.decode":                       "json.decode(value, maximum=64MiB) -> value",
	"hex":                               "hex(value, width=0) -> string",
	"http_post_json":                    "http_post_json(url, body, maximum=8MiB, timeout=60, tls_roots=None, response=False, headers=None, http_version='auto') -> file or response dict",
	"http_get":                          "http_get(url, maximum=64MiB, timeout=60) -> file",
	"http_file":                         "http_file(urls, size=None, name='HTTP range file', chunk_bytes=4MiB, cache_bytes=256MiB) -> file; omitted size uses HEAD discovery",
	"mirror_file":                       "mirror_file(urls, cache, key, sha256='', size=-1, maximum=64GiB, timeout=3600, retries=0, validate=None, background=False) -> file or request",
	"exists":                            "exists(name) -> bool",
	"open":                              "open(name, cache=None) -> file",
	"create_output":                     "create_output(name, size) -> file with flush() and close()",
	"repl":                              "repl() -> None",
	"load_fresh":                        "load_fresh(module) -> dict",
	"launcher":                          "launcher(systems) -> launcher",
	"windows.reactos_record":            "windows.reactos_record(kind, fields) -> bytes",
	"stdout":                            "stdout(value) -> None",
	"write":                             "write(name, value, max_bytes=64GiB) -> None",
	"archive.kwaj":                      "archive.kwaj(file, maximum=512MiB) -> file",
	"archive.nsis":                      "archive.nsis(file, maximum_bytes=512MiB, maximum_scan=16MiB, maximum_metadata=64MiB, maximum_instructions=1000000) -> nsis",
	"archive.nsis_list":                 "archive.nsis_list(file, maximum_scan=16MiB, maximum_metadata=64MiB, maximum_instructions=1000000) -> record",
	"archive.szdd_info":                 "archive.szdd_info(file, name, maximum=512MiB) -> record(file, name, decoded_size, compressed_size)",
	"archive.kwaj_info":                 "archive.kwaj_info(file, maximum=512MiB) -> record(file, name, method, decoded_size, compressed_size)",
	"archive.cab_set":                   "archive.cab_set(files, cache=True) -> cab",
	"archive.installer":                 "archive.installer(file, maximum_scan=256MiB, cache=True, maximum_bytes=512MiB) -> installer",
	"archive.installer_probe":           "archive.installer_probe(file, maximum_scan=256MiB, cache=True, maximum_bytes=512MiB) -> dict",
	"archive.installscript":             "archive.installscript(file) -> installscript",
	"archive.installshield":             "archive.installshield(header, cabinets, external={}) -> installshield",
	"block.cache":                       "block.cache(base, max_bytes=32MiB, chunk_size=64KiB)",
	"block.device":                      "block.device(file, format='raw', logical_block_size=512, physical_block_size=logical, writable=False)",
	"block.blank":                       "block.blank(size, logical_block_size=512) -> block_device",
	"block.nbd":                         "block.nbd(device, export_name='', max_request=8MiB, structured=True, handshake_timeout=10, request_timeout=30, workers=4)",
	"block.observe":                     "block.observe(base, coverage_ranges=262144) -> block device with traffic/coverage stats",
	"block.overlay":                     "block.overlay(base, max_dirty_bytes=128MiB, chunk_size=64KiB, trace_operations=0, coverage_ranges=0, compress=False)",
	"block.view":                        "block.view(device) -> live read-only file view",
	"block.temporary_overlay":           "block.temporary_overlay(base, directory) -> disposable sparse block device",
	"archive.ar":                        "archive.ar(file, maximum_entries=1M, maximum_metadata=64MiB) -> ar",
	"archive.aws":                       "archive.aws(file, maximum_records=1M) -> record",
	"archive.simh":                      "archive.simh(file, maximum_objects=1M, strict=True) -> record",
	"archive.qnx_demo_boot":             "archive.qnx_demo_boot(file) -> record",
	"archive.ibm9020_rld":               "archive.ibm9020_rld(file) -> record",
	"archive.rms_variable":              "archive.rms_variable(file, attributes, maximum_records=1M) -> record",
	"archive.vmsbackup_blocks":          "archive.vmsbackup_blocks(file, maximum_blocks=1M, maximum_records=1M, maximum_block_size=16MiB) -> record",
	"archive.vmsbackup":                 "archive.vmsbackup(file, maximum_blocks=1M, maximum_records=1M, maximum_block_size=16MiB, maximum_files=1M, maximum_attributes=256) -> record",
	"archive.arsenic":                   "archive.arsenic(file, maximum_decoded_bytes=256MiB, maximum_block_bytes=16MiB) -> file",
	"archive.lha":                       "archive.lha(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.hunk_objects":              "archive.hunk_objects(file, maximum_records=1M) -> record",
	"archive.hunk_load":                 "archive.hunk_load(file, maximum_records=1M) -> record",
	"archive.bsd_dump":                  "archive.bsd_dump(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.compress":                  "archive.compress(file, maximum_bytes=2GiB, zero_padding=False) -> file",
	"archive.pack":                      "archive.pack(file, maximum_bytes=2GiB) -> file",
	"archive.irix_product":              "archive.irix_product(file, maximum_entries=1M) -> record",
	"archive.irix_plan":                 "archive.irix_plan(descriptors, selected, machine={}, installed={}, versions={}, indexes={}, images={}, existing={}, previous={}) -> record",
	"binary.mips_coff_message_lengths":  "binary.mips_coff_message_lengths(file) -> list[record]",
	"binary.mips_coff":                  "binary.mips_coff(file, symbols=True) -> record",
	"binary.irix_executable":            "binary.irix_executable(file) -> record",
	"archive.irix_image":                "archive.irix_image(file, idb, image_name, maximum_entries=1M) -> record",
	"archive.irix_idb":                  "archive.irix_idb(file, maximum_entries=1M) -> record",
	"archive.irix_tape":                 "archive.irix_tape(file) -> record",
	"archive.mac_resource":              "archive.mac_resource(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.mac_resource_build":        "archive.mac_resource_build(entries, attributes=0) -> file",
	"archive.compactpro":                "archive.compactpro(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.stuffit":                   "archive.stuffit(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.tome":                      "archive.tome(file, maximum_entries=1M, maximum_decoded_bytes=256MiB) -> record",
	"archive.adcr":                      "archive.adcr(file, dictionary=None, maximum_decoded_bytes=256MiB) -> file",
	"archive.bru":                       "archive.bru(file, maximum_entries=1M) -> record",
	"filesystem.sgi_build":              "filesystem.sgi_build(partitions, root=0, swap=1, bootfile='', header_blocks=64, volume_files={}) -> file",
	"filesystem.chd":                    "filesystem.chd(file) -> file",
	"filesystem.sgi":                    "filesystem.sgi(file) -> record",
	"filesystem.apm":                    "filesystem.apm(file, block_size=512, maximum_entries=1M) -> record",
	"filesystem.apm_classic_scsi":       "filesystem.apm_classic_scsi(volume, driver, name) -> file",
	"filesystem.apm_hfs_disk":           "filesystem.apm_hfs_disk(volume, name) -> file",
	"filesystem.apm_hfs_optical":        "filesystem.apm_hfs_optical(volume, name, driver_disc=None) -> file",
	"filesystem.efs_build":              "filesystem.efs_build(entries, size, label='', modified=0) -> file",
	"filesystem.efs":                    "filesystem.efs(file, maximum_entries=1M) -> record",
	"filesystem.hfs":                    "filesystem.hfs(file, maximum_entries=1M, raw_forks=False) -> record",
	"filesystem.next_pc_disk":           "filesystem.next_pc_disk(root, label, boot1, boot2) -> file",
	"filesystem.ufs":                    "filesystem.ufs(file, maximum_entries=1M, maximum_blocks=1M) -> record",
	"filesystem.vmdk_stream":            "filesystem.vmdk_stream(file) -> file",
	"filesystem.ods2":                   "filesystem.ods2(file, maximum_entries=1M, maximum_depth=64) -> record",
	"filesystem.ods2_restore_image":     "filesystem.ods2_restore_image(saveset, sectors, tracks, cylinders, fixed_files=[]) -> file",
	"filesystem.ultrix_label":           "filesystem.ultrix_label(file) -> record",
	"filesystem.ckd_scan":               "filesystem.ckd_scan(file, max_tracks=16777216, max_errors=0) -> record",
	"filesystem.cms":                    "filesystem.cms(file, cylinder, cylinders=0, directory_origin=0, max_files=100000) -> record",
	"filesystem.cms_library":            "filesystem.cms_library(file, max_entries=1000000, max_bytes=512MiB) -> record",
	"filesystem.cms_unpack":             "filesystem.cms_unpack(file, record_format='F', max_bytes=256MiB) -> record",
	"filesystem.cms_module":             "filesystem.cms_module(file, record_format='V', max_entries=16000000, max_bytes=512MiB) -> record",
	"filesystem.cms_loadlib":            "filesystem.cms_loadlib(file, max_entries=1000000, max_bytes=512MiB) -> record",
	"filesystem.cms_csllib":             "filesystem.cms_csllib(file, max_entries=16000000, max_bytes=512MiB) -> record",
	"filesystem.object_deck":            "filesystem.object_deck(file, max_cards=10000000, max_bytes=256MiB) -> record",
	"filesystem.program_object":         "filesystem.program_object(file) -> file",
	"filesystem.cp_directory":           "filesystem.cp_directory(file, root=0, max_users=100000) -> record",
	"filesystem.ckd_image":              "filesystem.ckd_image(cylinders, heads, track_size, device, tracks={}) -> file",
	"filesystem.ckd_volume":             "filesystem.ckd_volume(parts) -> ckd_volume",
	"filesystem.ckd_vvr":                "filesystem.ckd_vvr(data) -> record",
	"filesystem.ckd_catalog_record":     "filesystem.ckd_catalog_record(data) -> record",
	"filesystem.ckd_vsam_records":       "filesystem.ckd_vsam_records(data, organization, ci_bytes, used_bytes, cis_per_ca, key_offset=0, key_length=0, index=None, index_ci_bytes=4096, index_used_bytes=0, index_root_rba=0, max_records=100000, max_record_bytes=16777216, max_intervals=1000000, max_bytes=67108864) -> list",
	"filesystem.ckd_control_interval":   "filesystem.ckd_control_interval(data) -> record",
	"filesystem.ckd_igw_attributes":     "filesystem.ckd_igw_attributes(data, max_cells=100000) -> list",
	"filesystem.ckd_attribute_page":     "filesystem.ckd_attribute_page(data) -> record",
	"filesystem.openbsd_label":          "filesystem.openbsd_label(file, label_offset=512) -> record",
	"filesystem.openbsd_disklabel":      "filesystem.openbsd_disklabel(sectors, bound_start, bound_end, partitions, uid='') -> bytes",
	"filesystem.xfs_lookup":             "filesystem.xfs_lookup(file, path, maximum_entries=1M, realtime_file=None) -> record or None",
	"filesystem.xfs_build":              "filesystem.xfs_build(entries, size, uuid, label='') -> file",
	"filesystem.xfs":                    "filesystem.xfs(file, maximum_entries=1M, realtime_file=None, path=\"/\") -> record",
	"archive.udif":                      "archive.udif(file) -> record",
	"archive.xar":                       "archive.xar(file, maximum_entries=100000) -> record",
	"archive.pbzx":                      "archive.pbzx(file, maximum_bytes=<unlimited>, replay_cache_bytes=0) -> file",
	"archive.lzfse":                     "archive.lzfse(file, maximum_bytes=<unlimited>) -> file",
	"archive.im4p":                      "archive.im4p(file) -> record",
	"archive.apple_archive":             "archive.apple_archive(file, maximum_entries=100000) -> entries",
	"archive.pbze":                      "archive.pbze(file, maximum_bytes=<unlimited>) -> file",
	"archive.img4":                      "archive.img4(payload, manifest=None) -> file",
	"archive.aea_metadata":              "archive.aea_metadata(file) -> record",
	"archive.aea":                       "archive.aea(file, key=None, maximum_bytes=4GiB) -> record",
	"filesystem.apfs":                   "filesystem.apfs(file) -> record",
	"filesystem.apfs_sealed_tree":       "filesystem.apfs_sealed_tree(records, block_size=4096, hash_type=1) -> record",
	"filesystem.mtree":                  "filesystem.mtree(file, maximum_entries=100000) -> list[record]",
	"archive.bom":                       "archive.bom(file, maximum_entries=1M) -> list[record]",
	"archive.cpio":                      "archive.cpio(file, maximum_entries=100000, apple_double=False) -> list[dict]",
	"archive.cpio_build":                "archive.cpio_build(entries) -> file",
	"archive.gzip_members":              "archive.gzip_members(file, maximum_bytes=512MiB, maximum_members=1024) -> list[file]",
	"filesystem.yaffs2_factory":         "filesystem.yaffs2_factory(file, maximum_entries=100000) -> list",
	"filesystem.ext4":                   "filesystem.ext4(file, maximum_entries=100000, maximum_depth=32) -> record",
	"filesystem.bfs_rebuild":            "filesystem.bfs_rebuild(source, size=0) -> file",
	"filesystem.fossil_build":           "filesystem.fossil_build(entries, size, config='') -> file",
	"filesystem.ultrix_disk":            "filesystem.ultrix_disk(root, bootstrap, sectors) -> file",
	"filesystem.ffs_build":              "filesystem.ffs_build(entries, size=0, extra=0, layout='raw', timestamp=1700000000) -> file",
	"filesystem.ext4_build":             "filesystem.ext4_build(entries, size, label='', uuid='', inode_count=0, ext2=False) -> file",
	"binary.locate_table":               "binary.locate_table(source, addresses, high=0xffffffff, top=10, word_mask=None, word_value=None) -> list[record]",
	"binary.ppc_census":                 "binary.ppc_census(source, ranges=None, byte_order=\"big\", samples=4, maximum=1073741824, flow=False) -> record",
	"binary.ppc_instructions":           "binary.ppc_instructions(source, offset=0, size=256, address=0, byte_order=\"big\", maximum=4096) -> list[record]",
	"binary.macho":                      "binary.macho(file, architecture=\"x86_64\", cpu_subtype=None) -> record",
	"binary.rpm_metadata":               "binary.rpm_metadata(file, maximum_entries=65536, maximum_bytes=16MiB) -> record",
	"binary.berkeley_db":                "binary.berkeley_db(file, maximum_entries=1000000) -> record",
	"binary.elf_symbols":                "binary.elf_symbols(file, maximum_symbols=1000000, maximum_string_bytes=16MiB, maximum_relocations=0)",
	"binary.elf_structs":                "binary.elf_structs(file, names)",
	"binary.bzimage_payload":            "binary.bzimage_payload(file) -> file",
	"binary.bzimage_release":            "binary.bzimage_release(file) -> string",
	"binary.amd64_translate":            "binary.amd64_translate(file, cr3, address) -> record",
	"binary.amd64_user_page_tables":     "binary.amd64_user_page_tables(kernel_root, base, mappings, supervisor_mappings=[]) -> file",
	"binary.perf":                       "binary.perf(file, maximum_records=1000000, maximum_samples=1000000, maximum_string_bytes=1MiB) -> record",
	"binary.plist":                      "binary.plist(source) -> value",
	"binary.plist_encode":               "binary.plist_encode(value) -> file",
	"binary.appledouble_metadata":       "binary.appledouble_metadata(file) -> dict(finder_info, resource, xattrs, other)",
	"binary.appledouble":                "binary.appledouble(file) -> dict[int,file]",
	"filesystem.hfs_build":              "filesystem.hfs_build(entries, size, label=\"Untitled\", hfs_plus=False, blessed_path=\"\") -> file",
	"filesystem.hfs_classic_build":      "filesystem.hfs_classic_build(entries, size, label=b\"Untitled\", boot_blocks=None, blessed_path=\"\") -> file",
	"archive.gzip":                      "archive.gzip(file, maximum_bytes=<unlimited>, cache=False) -> file",
	"archive.bzip2":                     "archive.bzip2(file, maximum_bytes=<unlimited>, cache=False) -> file",
	"archive.sevenzip":                  "archive.sevenzip(file, maximum_entries=1M, maximum_metadata=64MiB, max_dictionary=256MiB) -> sevenzip",
	"archive.sevenzip_unpack":           "archive.sevenzip_unpack(members, maximum_bytes, workers=4) -> list[file]",
	"archive.szdd":                      "archive.szdd(file, maximum=512MiB) -> file",
	"archive.sfp":                       "archive.sfp(file, maximum_entries=1M, maximum_metadata=64MiB) -> sfp",
	"archive.tar":                       "archive.tar(directory, compress='') -> bytes; archive.tar(file, maximum_entries=1M) -> tar",
	"archive.tar_stream":                "archive.tar_stream(file, maximum_entries=100000) -> auto",
	"archive.openpgp":                   "archive.openpgp(file, maximum_bytes, passphrase=None) -> file",
	"archive.rar":                       "archive.rar(file, maximum_entries=100000) -> RAR archive",
	"archive.zstd":                      "archive.zstd(file) -> file",
	"archive.omaha_payload":             "archive.omaha_payload(file, maximum_bytes=512MiB, max_dictionary=64MiB) -> file",
	"archive.lzma":                      "archive.lzma(file, maximum_bytes=512MiB, max_dictionary=64MiB) -> file",
	"archive.lz4":                       "archive.lz4(file, maximum_bytes=2GiB) -> file",
	"archive.xz":                        "archive.xz(file, max_dictionary=64MiB) -> file",
	"clock.monotonic":                   "clock.monotonic() -> elapsed seconds",
	"clock.profiler":                    "clock.profiler() -> clock.profiler",
	"clock.read_profiler":               "clock.read_profiler(max_files=16384, max_events=1024, min_seconds=0.01) -> clock.read_profiler",
	"renvo.go":                          "renvo.go(source, input, target, arena_size=32MiB) -> compiledModule",
	"renvo.cc":                          "renvo.cc(source, input, target, flags=[], arena_size=32MiB) -> compiledModule; input is a virtual source path or list of paths",
	"renvo.make":                        "renvo.make(source, target, input='Makefile', targets=[], output='', arena_size=32MiB) -> compiledModule; rebuilds Renvo recipes in memory; output selects the binary by virtual path relative to the Makefile",
	"binary.base64":                     "binary.base64(value, url=False, padding=True, maximum=512MiB)",
	"binary.hex":                        "binary.hex(value, maximum=512MiB)",
	"binary.slip_encode":                "binary.slip_encode(value, maximum=65536) -> bytes",
	"binary.slip_decode":                "binary.slip_decode(value, maximum=65536) -> (packets, remainder)",
	"binary.zlib":                       "binary.zlib(source, maximum=16MiB)",
	"binary.xml_many":                   "binary.xml_many(values, workers=4, maximum=16MiB, max_depth=256, max_nodes=1M, discard_whitespace=False, total_maximum=256MiB)",
	"binary.xml":                        "binary.xml(value, maximum=16MiB, max_depth=256, max_nodes=1M, discard_whitespace=False)",
	"database.ese":                      "database.ese(file) -> ESE database",
	"database.ese_build":                "database.ese_build(tables, database_pages=0, sort_data=None, page_size=32768, revision=0) -> file",
	"debug.mapsym":                      "debug.mapsym(data) -> list",
	"debug.disassemble":                 "debug.disassemble(data, address=0, architecture='i386', maximum=64MiB, count=-1); architectures: i8086/x86-16, i386/x86, amd64/x86_64",
	"debug.gdb":                         "debug.gdb(channel, memory_limit=64MiB, stop_queue=256, timeout=15)",
	"debug.select":                      "debug.select(values, timeout=-1)",
	"emulator.x86":                      "emulator.x86(image|code, base=0x1000, entry=None, instruction_limit=2M, memory_limit=32MiB, stack_size=1MiB, call_depth_limit=1024, trace=False, trace_limit=4096, profile=False, profile_interval=256, profile_limit=16384, image_name='main', fs_base=0, segment_size=4096)",
	"firmware.acpi_compatible_id":       "firmware.acpi_compatible_id(device, compatible_id)",
	"firmware.acpi_table":               "firmware.acpi_table(signature, body, revision=2, oem_id='TREXOS', oem_table_id='TREXACPI', oem_revision=1, creator_id='TREX', creator_revision=1)",
	"filesystem.mbr":                    "filesystem.mbr(file) -> parsed MBR; filesystem.mbr(size, boot_code=None, disk_signature=0, chs=None) -> builder",
	"os2.stream_profile":                "os2.stream_profile(source, maximum=64MiB) -> file",
	"os2.linear_executable":             "os2.linear_executable(source, maximum=64MiB) -> record(objects, resources, imports)",
	"os2.extended_attributes":           "os2.extended_attributes(value) -> list",
	"os2.profile":                       "os2.profile(entries) -> file",
	"filesystem.fat16":                  "filesystem.fat16(directory, size, boot_code=None, hidden_sectors=0, label='NO NAME', file_order=[], directory_label=True, extended_bpb=True, chs=None) -> file",
	"filesystem.fat12":                  "filesystem.fat12(directory, size, boot_code=None, hidden_sectors=0, label='NO NAME', file_order=[], directory_label=True, extended_bpb=False, chs=None, root_entries=512) -> file",
	"filesystem.gpt":                    "filesystem.gpt(file) -> parsed GPT; filesystem.gpt(size, disk_guid=...) -> builder",
	"filesystem.ntfs":                   "filesystem.ntfs(source, size=None, boot_code=None, hidden_sectors=0, label='NO NAME', version='1.1', log_file=None, upcase=None, upcase_profile='default')",
	"filesystem.ntfs_record":            "filesystem.ntfs_record(source, number)",
	"image.crop":                        "image.crop(source, x, y, width, height, maximum=128MiB, max_pixels=16MiP) -> file; PNG with only selected pixels, no source metadata",
	"image.compare":                     "image.compare(left, right, threshold=8, maximum=128MiB, max_pixels=16MiP) -> record",
	"image.info":                        "image.info(source, maximum=128MiB, max_pixels=16MiP) -> record",
	"image.decode":                      "image.decode(source, maximum=128MiB, max_pixels=16MiP) -> record",
	"image.pixel":                       "image.pixel(source, x, y, maximum=128MiB, max_pixels=16MiP) -> record",
	"image.sample":                      "image.sample(source, points, maximum=128MiB, max_pixels=16MiP) -> list[record]",
	"path.base":                         "path.base(path) -> string",
	"path.clean":                        "path.clean(path) -> logical absolute path",
	"path.dir":                          "path.dir(path) -> logical directory path",
	"path.ext":                          "path.ext(path) -> extension",
	"runtime.set_memory_limit":          "runtime.set_memory_limit(bytes) -> int",
	"runtime.release_memory":            "runtime.release_memory() -> None",
	"runtime.heap_profile":              "runtime.heap_profile(limit=20, order_by='sampled_bytes') -> record",
	"runtime.cpu_profile_start":         "runtime.cpu_profile_start() -> None",
	"runtime.cpu_profile_stop":          "runtime.cpu_profile_stop(limit=30) -> record",
	"runtime.host_memory":               "runtime.host_memory(pid=current_process) -> record",
	"runtime.stats":                     "runtime.stats() -> record",
	"windows.csp_registrations":         "windows.csp_registrations(file, strict=True)",
	"windows.creg_from_patches":         "windows.creg_from_patches(name, patches, keys=[], state=1, generation='windows95') -> file",
	"windows.creg_compare":              "windows.creg_compare(left, right) -> structural difference report",
	"windows.creg_keys":                 "windows.creg_keys(file) -> list[list[string]]",
	"windows.creg_patches":              "windows.creg_patches(file) -> list[dict]",
	"windows.icon":                      "windows.icon(file, index=0, width=32, height=32)",
	"windows.ne_fastboot":               "windows.ne_fastboot(modules, overlay_path='C:\\\\WINDOWS\\\\WIN100.OVL', maximum=64MiB) -> {bin, overlay}",
	"windows.setver":                    "windows.setver(source, name, major, minor, maximum=16MiB) -> file",
	"windows.win9x_vxd_unpack":          "windows.win9x_vxd_unpack(file) -> file",
	"windows.win9x_vxd_library":         "windows.win9x_vxd_library(base, members, exclude=[]) -> file",
	"windows.win9x_vxd_library_members": "windows.win9x_vxd_library_members(file) -> list[string]",
	"qemu.acpi_table":                   "qemu.acpi_table(file)",
	"rfe.backend":                       "rfe.backend(overlay_limit=268435456) -> vmm_backend",
	"rfe.run_real_mode":                 "rfe.run_real_mode(memory, registers, instruction_limit) -> result",
	"cc.prepare_ram":                    "cc.prepare_ram(ram, shared_workers=False) -> cc.prepared_ram",
	"cc.kernel_symbol":                  "cc.kernel_symbol(kernel, address) -> symbol or None",
	"cc.boot_sun386i":                   "cc.boot_sun386i(disk, until, timeout=120) -> record",
	"cc.boot_bsd":                       "cc.boot_bsd(os, kernel, marker, root=None, memory_mb=1024, timeout=60, console=None, overlay_limit=64MiB) -> result",
	"cc.backend":                        "cc.backend(acpi=False, pci_ide=False, pci_display=False, virtio_gpu=False, hpet=False, uefi=False, usb=False, sb16=False, ide_model='synthetic', ide_dma=True, overlay_limit=268435456, run_timeout=30.0, private_apple_isa=False, nested_vmx=False, cpu_model='default', pci_isa_bridge=False, p390=False, p390_s370=False, p390_start='', devices=[], svga=False, linux_rgb565=False, goldfish_fb=False, virgl=False) -> vmm_backend",
	"qemu.backend":                      "qemu.backend(binary='', machine='pc', machine_properties={}, accelerator='auto', firmware='bios', display_frontend='auto', display_zoom_to_fit=False, block_transport='auto', overlay_limit=256MiB, stderr_limit=1MiB, devices=[], netdevs=[], chardevs=[], options=[], acpi_tables=[], incoming=False)",
	"cc.p390":                           "cc.p390(name='p390', slot=5, s370=False, start='') -> pci_device",
	"qemu.chardev":                      "qemu.chardev(name, **properties)",
	"qemu.device":                       "qemu.device(name, **properties)",
	"qemu.extension":                    "qemu.extension(vm)",
	"qemu.netdev":                       "qemu.netdev(name, **properties)",
	"qemu.option":                       "qemu.option(name, value=None); -d accepts a list of debug event names",
	"vmm.backends":                      "vmm.backends()",
	"vmm.channel":                       "vmm.channel(kind, name, required=True)",
	"vmm.disk":                          "vmm.disk(source, name='disk0', bus='auto', media='disk', unit=-1, chs=None, read_only=None, snapshot=False, required=True)",
	"vmm.display":                       "vmm.display(mode, required=True)",
	"vmm.darwin_boot":                   "vmm.darwin_boot(kernel, command_line='', smc_osk=b'') -> vmm_darwin_boot",
	"vmm.arm64_platform":                "vmm.arm64_platform(create, gic_distributor=0, gic_redistributor=0) -> vmm_arm64_platform",
	"vmm.mmio":                          "vmm.mmio(address, size, read=None, write=None, widths=[1,2,4,8]) -> vmm_arm64_device",
	"vmm.darwin_nvram":                  "vmm.darwin_nvram(values) -> bytes",
	"vmm.arm64_boot":                    "vmm.arm64_boot(image, address, memory_base, entry=None, registers=None, system=None, guest_debug_exceptions=False) -> vmm_arm64_boot",
	"vmm.amd64_boot":                    "vmm.amd64_boot(ram, registers, cr3, gdt, gdt_limit, user=False, fs_base=0, gs_base=0, idt=0, idt_limit=0, syscall_entry=0, syscall_mask=0, kernel_gs_base=0, tss=0, tss_limit=0) -> vmm_amd64_boot",
	"vmm.darwin_arm64_boot":             "vmm.darwin_arm64_boot(kernel, device_tree, memory, memory_base, virtual_base, command_line='-v', entropy=None, payloads=None, nvram=None) -> vmm_arm64_boot",
	"binary.arm64_disassemble":          "binary.arm64_disassemble(source, offset=0, address=0, count=32) -> list",
	"binary.upx_dos_image":              "binary.upx_dos_image(source, header_offset) -> file",
	"binary.apple_device_tree":          "binary.apple_device_tree(file) -> record",
	"binary.encode_apple_device_tree":   "binary.encode_apple_device_tree(tree) -> file",
	"binary.encode_fdt":                 "binary.encode_fdt(tree) -> file",
	"vmm.linux_boot":                    "vmm.linux_boot(kernel, initramfs=None, command_line='')",
	"vmm.machine":                       "vmm.machine(architecture, memory, cpus=1, disks=[], networks=[], display=vmm.display('none'), channels=[], start_paused=False, required_capabilities=[], boot=None, platform=None)",
	"vmm.network":                       "vmm.network(kind, name='net0', required=True, switch=None, mac='')",
	"vmm.switch":                        "vmm.switch()",
	"vmm.workspace":                     "vmm.workspace(vms, create=None)",
	"vmm.resume_many":                   "vmm.resume_many(sessions)",
	"vmm.close_many":                    "vmm.close_many(sessions)",
	"vmm.start":                         "vmm.start(machine, backend)",
	"vmm.validate":                      "vmm.validate(machine, backend)",
	"windows.kd_early":                  "windows.kd_early(channel) -> windows.kd_early",
	"windows.kd":                        "windows.kd(channel, architecture='i386', packet_limit=65535, memory_limit=64MiB, event_queue=512)",
	"windows.catalog_hash":              "windows.catalog_hash(file, algorithm='sha1')",
	"windows.signing_identity":          "windows.signing_identity(certificate, private_key, chain=[]) -> signing identity",
	"windows.test_signing_identity":     "windows.test_signing_identity(subject, not_before, not_after, digest='sha256') -> signing identity",
	"windows.pe_sign":                   "windows.pe_sign(file, identity, replace=False, page_hashes=False, digest='sha256') -> bytes",
	"windows.catalog_members":           "windows.catalog_members(value)",
	"windows.pdb":                       "windows.pdb(file, stream_limit=256MiB)",
	"windows.symbol_server":             "windows.symbol_server(base_url, name, key, guid=None, age=None, maximum=256MiB, timeout=45)",
	"windows.ad_legacy_pek_list":        "windows.ad_legacy_pek_list(boot_key, key, salt, generated) -> bytes",
	"windows.ad_legacy_secret":          "windows.ad_legacy_secret(secret, key, salt) -> bytes",
	"windows.ad_replication_metadata":   "windows.ad_replication_metadata(attributes, invocation_id, changed, usn) -> bytes",
	"windows.ad_stored_sid":             "windows.ad_stored_sid(sid) -> bytes",
	"windows.ad_ancestors":              "windows.ad_ancestors(tags) -> bytes",
	"windows.ad_legacy_dn_binary":       "windows.ad_legacy_dn_binary(tag, value) -> bytes",
	"windows.winsock_catalog_item":      "windows.winsock_catalog_item(library, protocol, provider, catalog_id) -> bytes",
	"windows.guid_bytes":                "windows.guid_bytes(value) -> bytes",
	"windows.ad_replication_schedule":   "windows.ad_replication_schedule(hours) -> bytes",
	"windows.object_ace":                "windows.object_ace(type, flags, mask, sid, object_type='', inherited_type='') -> bytes",
	"windows.wmi_repository":            "windows.wmi_repository(files=None, documents=None, default_namespace='root\\cimv2', server_name='')",
}

// writeNativeStarlarkDocumentation reflects native namespace builtins so new
// entry points cannot silently disappear from the generated API reference.
// Opaque value methods are listed explicitly because they are capability-
// dependent and cannot all be instantiated while generating documentation.
func writeNativeStarlarkDocumentation(output *bytes.Buffer) error {
	output.WriteString("## Native namespaces and values\n\n")
	environment := predeclared()
	var topLevel []string
	for name, value := range environment {
		if _, ok := value.(*starlark.Builtin); ok {
			topLevel = append(topLevel, name)
		}
	}
	sort.Strings(topLevel)
	for _, name := range topLevel {
		description, err := nativeStarlarkDescription(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(output, "### `%s`\n\n`%s`\n\n%s\n\n", name, nativeStarlarkSignature(name), description)
	}
	var namespaces []string
	for name, value := range environment {
		if _, ok := value.(namespace); ok {
			namespaces = append(namespaces, name)
		}
	}
	sort.Strings(namespaces)
	for _, name := range namespaces {
		module := environment[name].(namespace)
		var builtins []string
		for attr, value := range module.attrs {
			if _, ok := value.(*starlark.Builtin); ok {
				builtins = append(builtins, attr)
			}
		}
		sort.Strings(builtins)
		for _, builtin := range builtins {
			qualified := name + "." + builtin
			signature := nativeStarlarkSignature(qualified)
			description, err := nativeStarlarkDescription(qualified)
			if err != nil {
				return err
			}
			fmt.Fprintf(output, "### `%s`\n\n`%s`\n\n%s\n\n", qualified, signature, description)
		}
	}
	var types []string
	for name := range nativeStarlarkTypes {
		types = append(types, name)
	}
	sort.Strings(types)
	for _, name := range types {
		methods := append([]string(nil), nativeStarlarkTypes[name]...)
		if name == "binary.cursor" {
			for _, codec := range binaryapi.ScalarCodecs {
				methods = append(methods, codec.Name+"()")
			}
		}
		if name == "binary.builder" {
			for _, codec := range binaryapi.ScalarCodecs {
				methods = append(methods, codec.Name+"(value)", "patch_"+codec.Name+"(offset, value)")
			}
		}
		if name == "emulator.x86" {
			methods = append(methods, "imports_named(names)", "provide_exports(callback, module, signatures, convention='stdcall')")
		}
		if name == "emulator.x86" || name == "emulator.machine" {
			for _, codec := range binaryapi.ScalarCodecs {
				methods = append(methods, "read_"+codec.Name+"(address)", "write_"+codec.Name+"(address, value)")
			}
		}
		sort.Strings(methods)
		description := nativeStarlarkValueDescriptions[name]
		if strings.TrimSpace(description) == "" {
			return fmt.Errorf("native value %s has no description", name)
		}
		fmt.Fprintf(output, "### `%s` value\n\n%s\n\nMethods and attributes: `%s`.\n\n", name, description, strings.Join(methods, "`, `"))
	}
	return nil
}

func nativeStarlarkSignature(qualified string) string {
	if signature := nativeStarlarkAdditionalSignatures[qualified]; signature != "" {
		return signature
	}
	if signature := nativeStarlarkSignatures[qualified]; signature != "" {
		return signature
	}
	if strings.HasPrefix(qualified, "binary.read_") {
		if codec, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "binary.read_")); ok {
			result := "int"
			if codec.Float {
				result = "float"
			}
			return qualified + "(source, offset=0) -> " + result
		}
	}
	if strings.HasPrefix(qualified, "binary.") {
		if _, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "binary.")); ok {
			return qualified + "(value) -> bytes"
		}
	}
	if strings.HasPrefix(qualified, "binary.builder.patch_") {
		if _, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "binary.builder.patch_")); ok {
			return qualified + "(offset, value) -> binary.builder"
		}
	}
	if strings.HasPrefix(qualified, "binary.builder.") {
		if _, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "binary.builder.")); ok {
			return qualified + "(value) -> binary.builder"
		}
	}
	if strings.HasPrefix(qualified, "binary.cursor.") {
		if codec, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "binary.cursor.")); ok {
			result := "int"
			if codec.Float {
				result = "float"
			}
			return qualified + "() -> " + result
		}
	}
	if strings.HasPrefix(qualified, "emulator.x86.read_") {
		if codec, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "emulator.x86.read_")); ok {
			result := "int"
			if codec.Float {
				result = "float"
			}
			return qualified + "(address) -> " + result
		}
	}
	if strings.HasPrefix(qualified, "emulator.x86.write_") {
		if _, ok := binaryapi.ScalarCodecNamed(strings.TrimPrefix(qualified, "emulator.x86.write_")); ok {
			return qualified + "(address, value) -> None"
		}
	}
	return qualified + "(...)"
}

func starlarkModuleDocstring(statement syntax.Stmt) (string, bool) {
	expression, ok := statement.(*syntax.ExprStmt)
	if !ok {
		return "", false
	}
	literal, ok := expression.X.(*syntax.Literal)
	if !ok || literal.Token != syntax.STRING {
		return "", false
	}
	value, ok := literal.Value.(string)
	return value, ok && strings.TrimSpace(value) != ""
}

func stdlibLabelForPath(modulePath string) string {
	directory, file := splitModulePath(modulePath)
	return fmt.Sprintf("@stdlib//%s:%s", directory, file)
}

func splitModulePath(modulePath string) (string, string) {
	index := strings.LastIndexByte(modulePath, '/')
	if index < 0 {
		return "", modulePath
	}
	return modulePath[:index], modulePath[index+1:]
}
