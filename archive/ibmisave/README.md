# IBM i optical save streams

`archive.ibmi_save(file)` reads the descriptor layout inspected on IBM i 7.5
optical distribution media. `auto` exposes `saveN/object-name/` directories with
`descriptor.bin`, `stored.bin`, `sections/N.bin`, `logical-sections/N.bin`, and an optional `trailer.bin`.
Duplicate names have occurrence subdirectories. Unknown EBCDIC identifier bytes
are percent-escaped; the original name bytes remain available in metadata.

Descriptors are 4096 bytes, with big-endian block counts in 512-byte units.
Section table entries preserve logical length, stored length and an opaque
address. Stored bytes are borrowed slices of the input, not extracted files.
Logical length is not an instruction to pad or decompress a section: those
semantics are not established. Some objects have additional data after the
declared sections; it is preserved as an uninterpreted trailer. Descriptor
declared logical blocks need not equal the sum of section logical lengths.

This is structural decoding, not IBM i object restoration. Standalone SAVF
528-byte transport records, unqualified descriptor release layouts, MI object
internals and companion-volume reconstruction are not implemented. There is no
claim of payload checksum validation. Native bounds checks cover descriptors,
section extents, padding, and entry budgets.

Stored and logical section lengths can differ substantially. The reader keeps
both lengths and does not fabricate the missing logical tail.

## Directory plan

`auto_plan` recognizes a directory containing `QLANGID` and `QUSRLIBS` from
its listing and proposes **Combine IBM i libraries**. Selecting
`$plans/ibmi-libraries` indexes library names across the variant directories;
opening a library parses its save stream and combines its save groups.
Paths use `LIBRARY/V7R5M0/level00/language2924/OBJECT/type-xxxx/`.
Duplicate object/type pairs retain numbered occurrences; metadata identifies
their source path, save group and descriptor offset. Original paths are unchanged.

Listing a proposal reads no member contents. Library contents are validated
lazily, and malformed or unsupported streams fail explicitly. Variants are kept
separate, not overlaid or chosen according to the browser's locale. The plan
does not merge QSYS product streams into user-library variants. Those streams
are browsable separately through the native LD_TRS transport view. It is not a complete distribution reconstruction.

## Structured object inspection (partial)

Object nodes expose JSON metadata lazily through `auto.MetadataView`, including
the save descriptor, section extents, and a verified common object header when
present. Raw type codes remain alongside IBM's documented external type names;
internal-only codes remain numeric. A matching name/type is required before
interpreting the common header. Four database objects in the inspected libraries
start with a different structure and do not pass that check.

The currently verified body layouts are:

- `19DB` save catalogs: library identity and counted 151-byte entries, each
  exposed in `catalog-entries` with name/type/associated-name metadata, counted
  descriptions (explicit IBM037 rendering), and its original record bytes.
  Catalog entries are not one-to-one with saved-object
  descriptors. Unidentified attributes and trailing catalog regions remain raw.
  Exact raw-name/type matches within the same save group are also shown on the
  corresponding object's metadata; duplicate catalog matches are retained.
- `1906` tables: the 256-byte mapping, also exposed as `table.bin`.
- `1903` job descriptions: user, job queue/library and routing-data prefix.
  Priority bytes remain raw because their order has not been established.
- `190A` character data areas: flags, declared byte length and value; invariant
  EBCDIC text is labelled as such and `value.bin` retains the original bytes.
- `0B90` data-space source sections: the inspected type-3, 93-byte row form
  exposes sequence/date metadata and an explicit IBM037 text rendering. The
  saved CCSID is not yet identified, so the filename and metadata identify the
  chosen rendering rather than claiming automatic character-set detection.

All object views currently report `decoding.complete=false`. Unknown fields,
other generations and other object bodies are not implied decoded. Source
inspection is bounded to 1 MiB per candidate section and reports unsupported
framing explicitly; absent logical tails are not fabricated. The common
simple-space body is exposed as `object-space.bin` only when its stored address
validates against the section extent. Larger raw content stays in file views.

Layout evidence comes from native REPL inspection of the original media, not
host extraction or third-party parser code. Semantic references:

- [IBM external object types](https://www.ibm.com/docs/en/i/7.5.0?topic=objects-external-object-types)
- [IBM CRTTBL](https://www.ibm.com/docs/en/i/7.4.0?topic=ssw_ibm_i_74%2Fcl%2Fcrttbl.html)
- [IBM source-file fields](https://www.ibm.com/docs/en/i/7.6.0?topic=file-creating-source-without-dds)

These references describe object semantics, not a guarantee that public API
receiver layouts match saved internal storage.

## Implementation provenance

The parser uses the observed record layouts and public semantic references above.
The native TERSE dictionary implementation draws on the Open Mainframe Project
reference algorithm. Its Apache-2.0 provenance is recorded in
`docs/third-party-format-references.md`.
Character conversion uses the BSD-3-Clause `golang.org/x/text` dependency;
its notice is retained in the repository's dependency licence notices.
This is a provenance statement, not a formal clean-room certification or a
determination of a user's rights to particular input media. The reader grants
no rights to redistribute the content it reads.

## Compressed transport and qualified generations

See [TRANSPORT.md](TRANSPORT.md) for codec-02 LD_TRS, retained opaque LD_LZ1
tails, release/target qualification, the restricted catalog-free boot750
profile, saved-address composition and explicit absent-byte errors. Catalog
profiles 0144, 0244, 0444, 0b44, 024a and 044a share the independently inspected 112-byte prefix and
counted 151-byte record table; generation bytes and opaque fields are retained.

For a V5R4 `0201` program object, `relocate_program_auxiliary(section, owner)`
relocates the owning segment pointer in supported complete `0018` sections,
including both observed storage-control values, as well as stored-form `0022`
sections with marker 0x20 at byte 40 and the two-page `00280010039000a4` form. Other bytes retain their saved values. The section index is zero-based. The reader checks
the release, section length and original owner before changing the pointer.

For an RS540 ordinary program (0201) or service program (0203), `restore_program_primary(installed, library, tod,
event_unix)` reconstructs its primary segment. Supply all segment bases
in save order, the library address, the header TOD and the UTC history
event in Unix seconds. The primary's counted 48-byte descriptors name its
program segments. Associated 0002 and 0019 spaces follow the core program
and have separate section entries. The stored representation keeps its
opaque body. The expanded representation relocates live links while
retaining saved copies at descriptor byte 24.

`restore_program_auxiliary(section, installed)` restores the section from
the complete placement. In expanded 0022 linkage, byte 24 points at the
first body page. Aligned references into saved program segments retain
their byte offsets. A 0002 space can contain inline data at +0x20 or a
vector of 16-byte (address, length) ranges into companion 0019 spaces.
The pointer at +0x18 locates the data following the vector, which may span
multiple pages. The data itself retains its saved bytes.

`restore_bootstrap_program_primary` uses QFILEIN's QINSTALL bindings for
the four-section installer programs. For its two-page spaces of type 19c6
and 19f4, `restore_bootstrap_space(installed, library, tod)` relocates the
self and space-data references and records the restore state in the primary
header.

`restore_ipl_program_primary` applies the initial QFILEIPL optical
program bindings to QINITO. In an ordinary RS540 install,
`restore_data_space(installed, library, profile, tod)` rebinds the saved
19xx space to its installed owner and library. A zero saved owner requires
a zero installed owner. For a 1905 command,
`restore_command(installed, auxiliary, library, profile, tod)` returns both
the primary and associated 0028 section with reciprocal installed links.

`restore_index(installed, auxiliary, library, profile, tod)` returns both
segments of an RS540 0e08 or 0e09 object. MACHINDX node bytes and the
associated-space data are retained. Header links and the index generation
are rebound. The last-search cache is cleared. For inline 19c1 and 19da
spaces, `restore_data_space` places the original data on its own page
boundary and returns one additional page.

On RS540 streams, `saved_profile_names()` joins a catalog's object type and
exact 30-byte name to a primary header in the same save group. Its result
maps saved nonzero profile addresses to the associated catalog name.
Conflicting bindings are an error. Internal objects without a matching
catalog row do not contribute a binding.

RS540 QLLDAT objects of type 1906 expose `restore_lic_language(address)`.
It returns the linked XCOFF data section at the supplied load address,
applying the section's 64-bit R_POS relocations against its external
definition. The original LIC save stream supplies both the pointers and
their addends. The RS540-G smoke checks all 91 linked sections against a
digest calculated independently from resident disk pages.

On RS540, QLINMTBL in B2924_02 group Q16 supplies the QSYS system entry
point list. Its `system_entry_table(programs, address, library, owner,
created, updated)` method produces the QINSEPT logical pages and MI
pointer tags. Each program binding is an installed segment base paired
with the original type-0201 primary. The saved byte at +0x105a and the
entry's mode determine the system pointer. Reserved slots have zero
data and clear tags.


For RS540 library save groups, `database_files()` returns the file description
and ordered record formats stored inside each database file's catalog entry.
Each format exposes its name and original bytes. Member data comes from the
separate 0b90 objects in the same save group. Each member exposes its name, saved descriptor address, attributes and section
counts. Standalone device-file sections remain available through `objects`.
Use `restore_member_index` with segment-base bindings to relocate a saved
0402 member index and its associated space.

For V5R4 library catalogs, `library_description_slots(include_references=True)`
retains the saved program and file references. Each result contains one or
more consecutive 512-byte slots. The first four bytes of the reference data
fit in the initial slot. Additional slots hold a four-byte marker and up to
508 payload bytes. The index locates the first slot of each object and stores
the count. Without the argument, the API returns the single-slot service
description used by existing callers.

RS540 save groups for the integrated file system expose `ifs_entries()`.
Directories carry their absolute path and a null data field. A stream file
carries its path, saved object identity and a bounded file view excluding
the sector padding. The B2924_02 Q00 groups for 5722SS1 and 5722999 use
this layout for their product manifests and translated agreement documents.

`restore_exit_registry` restores the RS540 registration object and its
three internal spaces. Its tag offsets address the returned segment from
byte zero. Only the registry primary has a containing library.
