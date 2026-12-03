package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// A library entry names only the file primary. The formats and sharing
// directories are permanent segments with body-relative pointer tags.
type databaseSegment struct {
	address uint64
	data    []byte
	tags    []int
}

type projectionSource struct {
	file                             DatabaseFile
	address, format, formatDirectory uint64
	storage                          uint64
	memberStorage                    map[string]uint64
	schema, compiled                 []byte
	dependents, formatUsers          []uint64
}

// logicalBindings returns the contiguous 128-byte base-file bindings in
// an RS540 logical description. The final 64 bytes are a separate trailer.
func logicalBindings(d []byte) ([]byte, int) {
	if len(d) < 0x420 || d[0]&0xe0 != 0xe0 {
		return nil, 0
	}
	count := int(binary.BigEndian.Uint16(d[6:]))
	at := int(binary.BigEndian.Uint32(d[0x14c:]))
	if count == 0 || at < 0x360 || at > len(d)-64 || count > (len(d)-at-64)/128 {
		return nil, 0
	}
	end := at + 64 + count*128
	if end != len(d) {
		id := catalogIdentifier(d, end)
		if id == nil || (len(id)+15)&^15 != len(d)-end {
			return nil, 0
		}
	}
	return d[at : at+128*count], at
}

func pointerRows(n int) []int {
	rows := make([]int, n)
	for i := range rows {
		rows[i] = 16 * (i + 1)
	}
	return rows
}

// restoreProjections restores complete groups of memberless files. Each
// physical placement is (file,format,data directory); each logical placement
// is its primary and one (format, optional sharing directory) per saved format.
// A format shared by several bindings has one directory row per binding.
func (a *Archive) restoreProjections(libName string, physical, logical map[string][]uint64, library, owner, formatOwner, directoryOwner, tod uint64, ccsid uint16, logicalOwner uint64) ([]databaseSegment, error) {
	placements := map[uint64]bool{library: true, owner: true, formatOwner: true, directoryOwner: true}
	for _, addr := range []uint64{library, owner, formatOwner, directoryOwner} {
		if addr == 0 || addr&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: invalid file owner or library placement")
		}
	}
	if logicalOwner == 0 {
		logicalOwner = owner
	}
	if logicalOwner&segmentOffsetMask != 0 || logicalOwner == library {
		return nil, fmt.Errorf("ibmi save: invalid logical owner")
	}
	placements[logicalOwner] = true
	for _, group := range []map[string][]uint64{physical, logical} {
		for name, addrs := range group {
			for i, addr := range addrs {
				if addr == 0 && logical[name] != nil && i > 0 {
					continue
				}
				if addr == 0 || addr&segmentOffsetMask != 0 || placements[addr] {
					return nil, fmt.Errorf("ibmi save: overlapping or invalid database placement for %s", name)
				}
				placements[addr] = true
			}
		}
	}
	files, err := a.DatabaseFiles()
	if err != nil {
		return nil, err
	}
	selected := map[string]bool{}
	for name := range logical {
		selected[name] = true
	}
	sources := map[string]*projectionSource{}
	seen := map[string]bool{}
	var segments []databaseSegment
	var physicalProfile, logicalProfile string
	for _, f := range files {
		ps := physical[f.Name]
		if f.Library != libName || ps == nil {
			continue
		}
		if (len(ps) != 3 && len(ps) != 4) || logical[f.Name] != nil || seen[f.Name] {
			return nil, fmt.Errorf("ibmi save: invalid physical file selection %s", f.Name)
		}
		if physicalProfile != "" && physicalProfile != f.Owner {
			return nil, nil
		}
		physicalProfile = f.Owner
		seen[f.Name] = true
		other, err := hasOtherLogicalDependent(files, f, selected)
		if err != nil || other {
			return nil, err
		}
		opts := physicalRestoreOptions{dataDirectory: ps[2], ccsid: ccsid}
		if len(ps) == 4 {
			opts.formatDirectory = ps[3]
		}
		primary, format, err := f.restorePhysical(ps[0], ps[1], library, owner, formatOwner, tod, opts)
		if err != nil || primary == nil {
			return nil, err
		}
		n := int(f.Description.Size())
		sources[f.Name] = &projectionSource{file: f, address: ps[0], format: ps[1], formatDirectory: opts.formatDirectory, schema: format[pageSize:], compiled: primary[pageSize+n:]}
		segments = append(segments, databaseSegment{ps[0], primary, []int{0x110, (n - 0x98) &^ 15}}, databaseSegment{ps[1], format, []int{0}})
	}
	if len(sources) == 0 || len(sources) != len(physical) {
		return nil, nil
	}
	for _, f := range files {
		ps := logical[f.Name]
		if f.Library != libName || ps == nil {
			continue
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("ibmi save: duplicate logical file %s", f.Name)
		}
		seen[f.Name] = true
		if logicalProfile != "" && logicalProfile != f.Owner || (f.Owner == physicalProfile) != (logicalOwner == owner) {
			return nil, nil
		}
		logicalProfile = f.Owner
		group, err := f.projectedLogical(sources, ps, library, logicalOwner, formatOwner, directoryOwner, tod)
		if err != nil || len(group) == 0 {
			return nil, err
		}
		segments = append(segments, group...)
	}
	if len(seen) != len(physical)+len(logical) {
		return nil, nil
	}
	for _, f := range files {
		base := sources[f.Name]
		if f.Library != libName || base == nil {
			continue
		}
		ps := physical[f.Name]
		n := len(base.dependents)
		if n == 0 || n > 65535 {
			return nil, nil
		}
		segments = append(segments, databaseSegment{ps[2], fileSharingDirectory(false, ps[2], directoryOwner, tod, base.dependents), pointerRows(n)})
		if base.formatDirectory != 0 {
			if len(base.formatUsers) == 0 || len(base.formatUsers) >= 65535 {
				return nil, nil
			}
			users := append([]uint64{base.address + 0x1900}, base.formatUsers...)
			segments = append(segments, databaseSegment{ps[3], fileSharingDirectory(true, ps[3], directoryOwner, tod, users), pointerRows(len(users))})
		}
	}
	return segments, nil
}

func (f DatabaseFile) projectedLogical(sources map[string]*projectionSource, ps []uint64, library, owner, formatOwner, directoryOwner, tod uint64) ([]databaseSegment, error) {
	if !f.standalone || f.Description == nil || f.Description.Size() < 0x420 || f.Description.Size() > 1<<20 || len(f.Formats) == 0 || len(ps) != 1+2*len(f.Formats) {
		return nil, nil
	}
	d, err := star.ReadAll(f.Description)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	bindings, at := logicalBindings(d)
	n := len(bindings) / 128
	keyPos := int(be.Uint32(d[0x154:]))
	if n == 0 || be.Uint16(d)&^0xc2 != 0xe228 || keyPos < 0x360 || keyPos > at || be.Uint64(d[0xe8:]) != 0 || be.Uint64(d[0xf8:]) != 0 {
		return nil, nil
	}
	var rules []logicalSelection
	if keyPos != 0x360 {
		if be.Uint32(d[0x150:]) != 0x360 {
			return nil, nil
		}
		rules, err = readLogicalSelections(d[0x360:keyPos], n)
		if err != nil || rules == nil {
			return nil, err
		}
	}
	if n == 1 && len(ps) == 3 && ps[1] == 0 && ps[2] == 0 {
		base := sources[textIdentifier(bindings[48:58])]
		if base == nil || base.file.Library != f.Library || base.file.Group != f.Group {
			return nil, nil
		}
		return f.externalProjection(base, d, at, ps[0], library, owner, tod, 0)
	}
	type installedFormat struct {
		schema                    []byte
		primary, directory, saved uint64
		refs                      int
	}
	formats := map[string]*installedFormat{}
	for i, savedFormat := range f.Formats {
		if ps[1+2*i] == 0 || formats[savedFormat.Name] != nil || savedFormat.Data == nil || savedFormat.Data.Size() < 127 || savedFormat.Data.Size() > 1<<24-pageSize {
			return nil, nil
		}
		data, err := star.ReadAll(savedFormat.Data)
		if err != nil {
			return nil, err
		}
		formats[savedFormat.Name] = &installedFormat{schema: data, primary: ps[1+2*i], directory: ps[2+2*i]}
	}
	var tables, keys []byte
	var tags []int
	clear(d[0x290:0x2a4])
	copy(d[0x290:], d[at+0x77:at+0x79])
	for i := range n {
		bindAt := at + 128*i
		bind := d[bindAt : bindAt+128]
		base := sources[textIdentifier(bind[48:58])]
		format := formats[textIdentifier(bind[68:78])]
		if base == nil || format == nil || base.file.Library != textIdentifier(bind[58:68]) || base.file.Group != f.Group {
			return nil, nil
		}
		parentType := be.Uint64(bind[8:]) & segmentOffsetMask
		if (parentType != 0x1900 && parentType != 0x1910) || be.Uint64(bind[40:])&segmentOffsetMask != 0x1900 {
			return nil, nil
		}
		if format.refs == 0 {
			if bind[78] != 0xd5 {
				return nil, nil
			}
			format.saved = be.Uint64(bind[40:])
			clear(bind[16:32])
		} else if bind[78] != 0xc4 || be.Uint64(bind[40:]) != format.saved {
			return nil, nil
		}
		format.refs++
		table, err := projectedFields(base.schema, format.schema, base.compiled)
		if err != nil || table == nil {
			return nil, err
		}
		var fields map[string]int
		if rules != nil {
			fields, err = selectionFields(format.schema, int(be.Uint16(format.schema[125:])))
			if err != nil {
				return nil, err
			}
			table = projectedExpressions(base.compiled, int(be.Uint16(table[6:])), table[8:])
			if table == nil {
				return nil, nil
			}
			table = rules[i].bind(fields, table)
			if table == nil {
				return nil, nil
			}
			columns := mappedColumns(base.schema, format.schema)
			if len(columns) > 0 && columns[len(columns)-1].translate {
				table = appendTranslation(table, len(columns))
			}
		}
		if be.Uint32(bind[0x63:]) != uint32(len(d)+len(tables)) || be.Uint32(bind[0x67:]) != uint32(len(table)) {
			return nil, nil
		}
		tables = append(tables, table...)
		if rules != nil {
			tables = append(tables, make([]byte, (-(len(d)+len(tables)))&15)...)
		}
		nkeys := int(be.Uint16(bind[0x73:]))
		keyBytes := 2 + 4*nkeys
		if nkeys == 0 || keyPos+16*nkeys > at || be.Uint32(bind[0x6b:]) != be.Uint32(d[14:])+uint32(len(keys)) || be.Uint32(bind[0x6f:]) != uint32(keyBytes) {
			return nil, nil
		}
		keyList := logicalKeyList(d[keyPos:keyPos+16*nkeys], int(be.Uint16(base.schema[125:])))
		if keyList == nil {
			return nil, nil
		}
		if rules != nil && !rules[i].collectKeys(d[keyPos:keyPos+16*nkeys], table, fields) {
			return nil, nil
		}
		keys = append(keys, keyList...)
		keyPos += 16 * nkeys
		be.PutUint64(bind[8:], base.address+0x1910)
		be.PutUint64(bind[40:], format.primary+0x1900)
		tags = append(tags, bindAt, bindAt+32)
		base.dependents = append(base.dependents, ps[0]+0x1900)
	}
	if keyPos != at || be.Uint32(d[14:]) != uint32(len(d)+len(tables)) || be.Uint32(d[18:]) != uint32(len(keys)) {
		return nil, nil
	}
	body := append(append(d, tables...), keys...)
	if rules != nil {
		body, err = appendLogicalSelections(body, rules)
		if err != nil || body == nil {
			return nil, err
		}
	}
	if be.Uint32(d[0x15c:]) != uint32(len(body)) {
		return nil, nil
	}
	segments := []databaseSegment{{ps[0], f.databasePrimary(body, ps[0], library, owner, tod), tags}}
	for _, savedFormat := range f.Formats {
		format := formats[savedFormat.Name]
		parent := ps[0]
		if format.refs == 0 || (format.refs > 1) != (format.directory != 0) {
			return nil, nil
		}
		if format.directory != 0 {
			parent = format.directory
			refs := make([]uint64, format.refs)
			for i := range refs {
				refs[i] = ps[0] + 0x1900
			}
			segments = append(segments, databaseSegment{parent, fileSharingDirectory(true, parent, directoryOwner, tod, refs), pointerRows(len(refs))})
		}
		be.PutUint64(format.schema[8:], parent+0x1900)
		name := bytes.Repeat([]byte{0x40}, 30)
		copy(name, format.schema[52:62])
		segments = append(segments, databaseSegment{format.primary, databaseSpace(0x1951, name, format.schema, format.primary, 0, formatOwner, 0xff1c, tod), []int{0}})
	}
	return segments, nil
}

// An external E format names the physical file that supplies it. Both files
// register in the format directory with subtype 1900. The logical control
// contains an internal and external representation of every physical field.
func hasMemberNamed(f DatabaseFile, name string) bool {
	for _, m := range f.Members {
		if m.Name == name {
			return true
		}
	}
	return false
}

func (f DatabaseFile) externalProjection(base *projectionSource, d []byte, at int, address, library, owner, tod, member uint64) ([]databaseSegment, error) {
	be := binary.BigEndian
	bind := d[at : at+128]
	if member == 0 {
		if be.Uint64(d[0xe8:]) != 0 || be.Uint64(d[0xf8:]) != 0 || (bind[78] != 0xc2 && (bind[78] != 0xc5 || textIdentifier(bind[79:89]) != base.file.Name || textIdentifier(bind[89:99]) != base.file.Library)) {
			return nil, nil
		}
	} else {
		if bind[78] != 0xc2 || textIdentifier(bind[48:58]) != base.file.Name || be.Uint64(d[0xe8:]) != be.Uint64(d[0xf8:]) || be.Uint64(d[0xe8:])&segmentOffsetMask != 0xd10 {
			return nil, nil
		}
		members, err := f.logicalMembers(1)
		if err != nil || len(members) != 1 {
			return nil, err
		}
		for _, sel := range members[0].selectors {
			if !hasMemberNamed(base.file, sel.name) {
				return nil, fmt.Errorf("ibmi save: unresolved base member %s", sel.name)
			}
		}
		var handle [8]byte
		if _, err = star.ReadFullAt(f.logicalAttributes, handle[:], 120); err != nil {
			return nil, err
		}
		if be.Uint64(handle[:]) != be.Uint64(d[0xe8:]) {
			return nil, fmt.Errorf("ibmi save: contradictory logical member descriptor")
		}
		be.PutUint64(d[0xe8:], member+0xd10)
		be.PutUint64(d[0xf8:], member+0xd10)
	}
	if (bind[78] == 0xc5 && base.formatDirectory == 0) ||
		textIdentifier(bind[58:68]) != base.file.Library || textIdentifier(bind[68:78]) != f.Formats[0].Name || f.Formats[0].Name != base.file.Formats[0].Name ||
		(be.Uint64(bind[8:])&segmentOffsetMask != 0x1900 && !(bind[78] == 0xc2 && be.Uint64(bind[8:])&segmentOffsetMask == 0x1910)) || be.Uint32(bind[0x63:]) != uint32(len(d)) {
		return nil, nil
	}
	src, other := base.file.Formats[0].Data, f.Formats[0].Data
	if src == nil || other == nil || src.Size() != other.Size() || src.Size() < 127 || src.Size() > 1<<24-pageSize {
		return nil, nil
	}
	saved, err := star.ReadAll(src)
	if err != nil {
		return nil, err
	}
	logical, err := star.ReadAll(other)
	if err != nil || !bytes.Equal(saved, logical) {
		return nil, err
	}
	var ref [8]byte
	if _, err = star.ReadFullAt(base.file.Description, ref[:], base.file.Description.Size()-0x98); err != nil {
		return nil, err
	}
	if !bytes.Equal(ref[:], bind[40:48]) {
		return nil, nil
	}
	n := int(be.Uint16(saved[125:]))
	declared := int(be.Uint32(bind[0x67:]))
	var table []byte
	next := len(d) + declared
	switch declared {
	case 6:
		// An identity projection has no expressions and its key list
		// immediately follows the six-byte table.
		if bind[78] != 0xc2 || be.Uint16(d)&^0xc0 != 0xe228 {
			return nil, nil
		}
		table = []byte{0, 0, 0, 6, 0, 0}
	case 36 + 160*n:
		table = inheritedFields(base.compiled, n)
		if table == nil {
			return nil, nil
		}
		next = (next + 15) &^ 15
	default:
		return nil, nil
	}
	nkeys := int(be.Uint16(d[8:]))
	if at != 0x360+16*nkeys || nkeys == 0 || be.Uint32(d[14:]) != uint32(next) || be.Uint32(bind[0x6b:]) != uint32(next) ||
		be.Uint32(d[18:]) != uint32(2+4*nkeys) || be.Uint32(d[0x15c:]) != uint32(next+2+4*nkeys) {
		return nil, nil
	}
	keys := logicalKeyList(d[0x360:at], n)
	if keys == nil {
		return nil, nil
	}
	if be.Uint16(d)&0x80 == 0 || len(base.file.Members) > 1 {
		clear(d[0x290:0x2a4])
	}
	copy(d[0x290:0x292], bind[0x77:0x79])
	be.PutUint64(bind[8:], base.address+0x1910)
	be.PutUint64(bind[40:], base.format+0x1900)
	body := make([]byte, next+len(keys))
	copy(body, d)
	copy(body[len(d):], table)
	copy(body[next:], keys)
	base.dependents = append(base.dependents, address+0x1900)
	base.formatUsers = append(base.formatUsers, address+0x1900)
	primary := f.databasePrimary(body, address, library, owner, tod)
	tags := []int{at, at + 32}
	if member != 0 {
		tags = append([]int{0xe0, 0xf0}, tags...)
		if f.Library != "QSYS" {
			primary[0xc9] |= 1
		}
	}
	return []databaseSegment{{address, primary, tags}}, nil
}

// A 0103 table carries an expression plus external and internal field
// descriptions for every column of an inherited record format.
func inheritedFields(compiled []byte, n int) []byte {
	return projectedExpressions(compiled, n, nil)
}

// The expression and external field rows refer to the physical field.
// The internal row refers to its position in the logical record.
func projectedExpressions(compiled []byte, n int, mapping []byte) []byte {
	be := binary.BigEndian
	if n < 1 || len(compiled) < 172 || mapping == nil && len(compiled) < 172+16*n {
		return nil
	}
	declared := 36 + 160*n
	table := make([]byte, declared)
	be.PutUint32(table, uint32(len(table)))
	be.PutUint16(table[4:], 0x0103)
	be.PutUint16(table[16:], uint16(n))
	external := 32 + 96*n
	internal := external + 2 + 32*n
	be.PutUint16(table[external:], uint16(n))
	be.PutUint16(table[internal:], uint16(n))
	for i := range n {
		physical := i + 1
		if mapping != nil {
			if len(mapping) != 32*n {
				return nil
			}
			physical = int(be.Uint16(mapping[32*i:]))
		}
		if physical < 1 || physical > (len(compiled)-172)/16 {
			return nil
		}
		entry := compiled[172+(physical-1)*16 : 172+physical*16]
		expr := table[32+i*96:]
		be.PutUint16(expr[2:], uint16(physical))
		be.PutUint16(expr[32:], 5)
		copy(expr[34:38], entry[:4])
		expr[38] = entry[7] & 0x80
		expr[60] = 3
		be.PutUint16(expr[64:], 5)
		out := table[external+2+i*32:]
		in := table[internal+2+i*32:]
		be.PutUint16(out, uint16(physical))
		copy(out[2:6], entry[:4])
		out[6] = entry[7] & 0x80
		copy(in[:7], out[:7])
		be.PutUint16(in, uint16(i+1))
		be.PutUint16(in[20:], 1)
		switch be.Uint16(entry) {
		case 0, 1, 2, 3, 4:
		case 8, 9:
			be.PutUint16(out[2:], 4)
		default:
			return nil
		}
	}
	return table
}

// inheritedBindings builds a 0103 table and key list for each base-format
// binding. B inherits a physical format. N defines a logical format from
// fields of the same base and creates a separate record format object.
func (f DatabaseFile) inheritedBindings(sources map[string]*projectionSource, d []byte, at int, file uint64, memberChain []uint64, library, owner, tod uint64, formatPlacements []uint64, formatOwner uint64) ([]databaseSegment, error) {
	be := binary.BigEndian
	n := int(be.Uint16(d[6:]))
	members, err := f.logicalMembers(n)
	if err != nil || len(members) == 0 || len(members) != len(memberChain) {
		return nil, err
	}
	for _, binding := range members {
		for _, sel := range binding.selectors {
			row := d[at+128*(sel.format-1):]
			parent := sources[textIdentifier(row[48:58])]
			if parent == nil || !hasMemberNamed(parent.file, sel.name) {
				return nil, fmt.Errorf("ibmi save: unresolved base member %s", sel.name)
			}
		}
	}
	if members[0].descriptor+0xd10 != be.Uint64(d[0xe8:]) || members[len(members)-1].descriptor+0xd10 != be.Uint64(d[0xf8:]) {
		return nil, fmt.Errorf("ibmi save: inconsistent logical member endpoints")
	}
	keyStart := int(be.Uint32(d[0x154:]))
	selectStart := int(be.Uint32(d[0x150:]))
	if keyStart < 0x360 || keyStart > at {
		return nil, nil
	}
	var rules []logicalSelection
	if selectStart != 0 {
		if selectStart != 0x360 {
			return nil, nil
		}
		rules, err = readLogicalSelections(d[selectStart:keyStart], n)
		if err != nil || rules == nil {
			return nil, err
		}
	} else if keyStart != 0x360 {
		return nil, nil
	} else if be.Uint32(d[0x142:]) != 0 {
		rules = make([]logicalSelection, n)
	}
	endKeys := logicalKeyEnd(d, at, keyStart)
	cols := (endKeys - keyStart) / (16 * n)
	if cols <= 0 || endKeys != keyStart+16*n*cols {
		return nil, nil
	}
	body := bytes.Clone(d)
	be.PutUint64(body[0xe8:], memberChain[0]+0xd10)
	be.PutUint64(body[0xf8:], memberChain[len(memberChain)-1]+0xd10)
	// A single logical format retains its saved sort-sequence name and
	// version. A multi-format projection has one sort description per binding.
	if n > 1 || d[at+78] != 0xd5 {
		clear(body[0x290:0x2a4])
	}
	be.PutUint16(body[0x290:], be.Uint16(d[10:]))
	tags := []int{0xe0, 0xf0}
	var keys []byte
	used := map[string]bool{}
	formats := map[string]int{}
	for i, format := range f.Formats {
		if _, duplicate := formats[format.Name]; duplicate {
			return nil, fmt.Errorf("ibmi save: ambiguous logical format %s", format.Name)
		}
		formats[format.Name] = i
	}
	sections := make([]databaseSegment, 1, 1+len(formats))
	for i := range n {
		pos := at + 128*i
		bind := d[pos : pos+128]
		name := textIdentifier(bind[48:58])
		base := sources[name]
		if base == nil || textIdentifier(bind[58:68]) != f.Library {
			return nil, nil
		}
		used[name] = true
		parentType := be.Uint64(bind[8:]) & segmentOffsetMask
		if (parentType != 0x1900 && parentType != 0x1910) || be.Uint64(bind[40:])&segmentOffsetMask != 0x1900 || len(base.compiled) < 172 {
			return nil, nil
		}
		count := int(be.Uint32(base.compiled[104:]))
		var schema []byte
		formatAddress := base.format
		formatName := textIdentifier(bind[68:78])
		switch bind[78] {
		case 0xc2: // B inherits the entire physical format.
			var format [8]byte
			if _, err := star.ReadFullAt(base.file.Description, format[:], base.file.Description.Size()-0x98); err != nil {
				return nil, err
			}
			if formatName != base.file.Formats[0].Name || !bytes.Equal(format[:], bind[40:48]) {
				return nil, nil
			}
		case 0xd5: // N defines a format owned by this logical file.
			slot, ok := formats[formatName]
			if !ok {
				return nil, nil
			}
			delete(formats, formatName)
			if base.schema == nil {
				base.schema, err = star.ReadAll(base.file.Formats[0].Data)
				if err != nil {
					return nil, err
				}
			}
			schema, err = inheritedPrefixFormat(base.file.Formats[0], f.Formats[slot])
			if err != nil || schema == nil {
				return nil, err
			}
			count = int(be.Uint16(schema[125:]))
			formatAddress = formatPlacements[slot]
			be.PutUint64(schema[8:], file+0x1900)
			raw := bytes.Repeat([]byte{0x40}, 30)
			copy(raw, schema[52:62])
			sections = append(sections, databaseSegment{formatAddress, databaseSpace(0x1951, raw, schema, formatAddress, 0, formatOwner, 0xff1c, tod), []int{0}})
			clear(body[pos+16 : pos+32])
		default:
			return nil, nil
		}
		if count < 1 || count > 0xffff || len(body)+36+160*count > 1<<24-pageSize {
			return nil, nil
		}
		declared := int(be.Uint32(bind[0x67:]))
		compact := rules == nil && (declared == 6 || declared == 8+32*count)
		var table []byte
		mapped := mappedColumns(base.schema, schema)
		if compact {
			if bind[78] == 0xc2 && declared == 6 {
				table = []byte{0, 0, 0, 6, 0, 0}
			} else if bind[78] == 0xd5 && declared == 8+32*count && len(base.compiled) >= 172+16*count {
				table = make([]byte, declared)
				be.PutUint32(table, uint32(declared))
				be.PutUint16(table[4:], 0x102)
				be.PutUint16(table[6:], uint16(count))
				pos := 127
				for j := range count {
					field := schema[pos:]
					source := j + 1
					if len(mapped) != 0 {
						source = mapped[j].source
					}
					if 172+16*source > len(base.compiled) {
						return nil, nil
					}
					writeExternalField(table[8+32*j:], source, field, base.compiled[172+16*(source-1):])
					pos += int(be.Uint16(field))
				}
			}
		} else if len(mapped) != 0 {
			table = mappedExpressions(base.compiled, mapped)
		} else {
			table = inheritedFields(base.compiled, count)
		}
		if table == nil {
			return nil, nil
		}
		var fields map[string]int
		if rules != nil {
			if schema == nil {
				schema, err = star.ReadAll(base.file.Formats[0].Data)
				if err != nil {
					return nil, err
				}
			}
			fields, err = selectionFields(schema, count)
			if err != nil {
				return nil, err
			}
			if len(rules[i].terms) != 0 {
				table = rules[i].bind(fields, table)
				if table == nil {
					return nil, nil
				}
			}
		}
		if len(mapped) > 0 && mapped[len(mapped)-1].translate {
			table = appendTranslation(table, count)
		}
		if len(mapped) > 0 && (compact || mapped[len(mapped)-1].translate) {
			clear(body[0x292:0x2a4])
		}
		if int(be.Uint32(bind[0x63:])) != len(body) || int(be.Uint32(bind[0x67:])) != len(table) {
			return nil, nil
		}
		be.PutUint64(body[pos+8:], base.address+0x1910)
		be.PutUint64(body[pos+40:], formatAddress+0x1900)
		tags = append(tags, pos, pos+32)
		body = append(body, table...)
		if !compact {
			body = append(body, make([]byte, (-len(body))&15)...)
		}
		k := keyStart + 16*cols*i
		list := inheritedKeyList(d[k:k+16*cols], count)
		if list == nil || int(be.Uint32(bind[0x6b:])) != int(be.Uint32(d[14:]))+len(keys) || int(be.Uint32(bind[0x6f:])) != len(list) {
			return nil, nil
		}
		if rules != nil && !rules[i].collectKeys(d[k:k+16*cols], table, fields) {
			return nil, nil
		}
		keys = append(keys, list...)
	}
	if len(formats) != 0 || len(used) != len(sources) || int(be.Uint32(d[14:])) != len(body) || int(be.Uint32(d[18:])) != len(keys) {
		return nil, nil
	}
	body = append(body, keys...)
	if rules != nil {
		body, err = appendLogicalSelections(body, rules)
		if err != nil || body == nil {
			return nil, err
		}
	}
	// Multi-member files reserve the rest of the page for the prefetch
	// header. Its tagged endpoints describe the installed member chain.
	if len(memberChain) > 1 {
		start := (len(body) + 15) &^ 15
		end := (start + 64 + pageSize - 1) &^ (pageSize - 1)
		if be.Uint32(d[0xcd:]) != 0 || int(be.Uint32(d[0x15c:])) != end {
			return nil, nil
		}
		body = append(body, make([]byte, end-len(body))...)
		be.PutUint32(body[0xcd:], uint32(start))
		be.PutUint32(body[start:], 1)
		copy(body[start+8:start+32], []byte{0x40, 0x40, 0xd7, 0xd9, 0xc5, 0x6d, 0xc6, 0xc5, 0xe3, 0xc3, 0xc8, 0x40, 0xc8, 0xc5, 0xc1, 0xc4, 0xc5, 0xd9, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
		be.PutUint64(body[start+40:], memberChain[0]+0xd10)
		be.PutUint64(body[start+56:], memberChain[len(memberChain)-1]+0xd10)
		tags = append(tags, start+32, start+48)
	}
	if int(be.Uint32(d[0x15c:])) != len(body) {
		return nil, nil
	}
	primary := f.databasePrimary(body, file, library, owner, tod)
	if f.Library != "QSYS" {
		primary[0xc9] |= 1
	}
	sections[0] = databaseSegment{file, primary, tags}
	return sections, nil
}

// A translated DDS key directory ends before its 256-byte alternate
// collating sequence and sort-sequence identification.
func logicalKeyEnd(d []byte, bindings, keyStart int) int {
	start := int(binary.BigEndian.Uint32(d[0x158:]))
	if start > keyStart && start+0x170 == bindings && bindings <= len(d) && binary.BigEndian.Uint16(d[start+256:]) != 0 {
		return start
	}
	return bindings
}

// A selector can occupy a slot by itself. The save uses both a padded
// empty field and a typed field descriptor with ordinal zero.
func selectorOnly(row []byte) bool {
	return len(bytes.Trim(row[:10], "\x40")) == 0 && (len(bytes.Trim(row[11:16], "\x40")) == 0 ||
		binary.BigEndian.Uint16(row[11:]) == 0 && row[13]&^0x40 == 1 && binary.BigEndian.Uint16(row[14:]) == 0)
}

// A format-selector entry precedes its field in the packed key. An
// EBCDIC-blank slot contributes only its selector.
func inheritedKeyList(rows []byte, fields int) []byte {
	be := binary.BigEndian
	if len(rows)%16 != 0 || len(rows)/16 > 0x7fff {
		return nil
	}
	keys := make([]byte, 2)
	for at := 0; at < len(rows); at += 16 {
		row := rows[at : at+16]
		if row[10] != 0 {
			keys = be.AppendUint16(keys, uint16(row[10]))
			keys = be.AppendUint16(keys, 0x10)
		}
		if selectorOnly(row) {
			continue
		}
		n := int(be.Uint16(row[11:]))
		if n < 1 || n > fields || row[13]&^0xc8 != 1 || be.Uint16(row[14:]) != 0 {
			return nil
		}
		keys = be.AppendUint16(keys, uint16(n))
		keys = be.AppendUint16(keys, uint16(row[13]&0xc8))
	}
	be.PutUint16(keys, uint16((len(keys)-2)/4))
	return keys
}

// A DDS SST field selects an inclusive, one-based range of a physical
// varying character column. The logical record can expose both the slice
// and the entire source column. Both have the same physical field number.
type mappedColumn struct {
	source, start, end int
	narrow             int
	fixedView          bool
	padding            int
	translate          bool
}

func mappedColumns(base, schema []byte) []mappedColumn {
	be := binary.BigEndian
	if len(base) < 127 || len(schema) < 127 {
		return nil
	}
	n := int(be.Uint16(schema[125:]))
	physical := int(be.Uint16(base[125:]))
	if n == 0 || physical == 0 || n > (len(schema)-127)/81 {
		return nil
	}
	type column struct {
		number int
		field  []byte
	}
	byName := make(map[string]column, physical)
	at := 127
	for i := range physical {
		if at+81 > len(base) {
			return nil
		}
		size := int(be.Uint16(base[at:]))
		if size < 81 || size > len(base)-at {
			return nil
		}
		row := base[at : at+size]
		byName[string(row[12:22])] = column{i + 1, row}
		at += size
	}
	var columns []mappedColumn
	var projected bool
	at = 127
	for range n {
		if at+81 > len(schema) {
			return nil
		}
		size := int(be.Uint16(schema[at:]))
		if size < 81 || size > len(schema)-at {
			return nil
		}
		row := schema[at : at+size]
		src, ok := byName[string(row[2:12])]
		if !ok {
			return nil
		}
		c := mappedColumn{source: src.number}
		projected = projected || src.number != len(columns)+1
		if be.Uint16(row[22:]) == 4 && be.Uint16(src.field[22:]) == 0x8004 && size < 182 && int(be.Uint16(row[29:]))+2 == int(be.Uint16(src.field[29:])) && bytes.Equal(row[31:35], src.field[31:35]) {
			c.fixedView = true
			projected = true
		} else if be.Uint16(row[22:]) == 4 && be.Uint16(src.field[22:]) == 0x8004 {
			if size < 182 || int(be.Uint16(row[148:])) != src.number || !bytes.Equal(row[166:176], row[2:12]) || be.Uint16(row[176:]) != 1 {
				return nil
			}
			c.start, c.end = int(be.Uint16(row[178:])), int(be.Uint16(row[180:]))
			if c.start < 1 || c.end < c.start || c.end > int(be.Uint16(src.field[29:]))-2 || c.end-c.start+1 != int(be.Uint16(row[29:])) {
				return nil
			}
		} else if be.Uint16(row[22:]) == 4 && be.Uint16(src.field[22:]) == 4 &&
			be.Uint16(row[29:]) > 0 && be.Uint16(row[29:]) < be.Uint16(src.field[29:]) && bytes.Equal(row[31:35], src.field[31:35]) {
			c.narrow = int(be.Uint16(row[29:]))
		} else if be.Uint16(row[22:]) == 4 && be.Uint16(src.field[22:]) == 4 && be.Uint16(row[29:]) > be.Uint16(src.field[29:]) && bytes.Equal(row[31:35], src.field[31:35]) {
			c.padding = int(be.Uint16(row[29:]) - be.Uint16(src.field[29:]))
			projected = true
		} else if !bytes.Equal(row[22:24], src.field[22:24]) || !bytes.Equal(row[29:35], src.field[29:35]) {
			return nil
		}
		// A DDS TRNTBL expression references the first 256-byte
		// translation table in the format trailer.
		if len(row) >= 0xd0 && be.Uint32(row[0xc2:]) == 0x00100002 && row[0xc6] == 0x0b {
			if row[0xc8] != 1 || be.Uint16(row[22:]) != 4 || len(columns)+1 != n || formatTranslation(schema) == nil {
				return nil
			}
			c.translate = true
			projected = true
		}
		columns = append(columns, c)
		at += size
	}
	if !projected && n <= physical {
		return nil
	}
	return columns
}

// RS540 stores one table count followed by the 256 lookup bytes, the
// qualified table name, its CCSID and six reserved bytes.
func formatTranslation(schema []byte) []byte {
	const trailer = 2 + 256 + 20 + 8
	if len(schema) < 50 {
		return nil
	}
	size := int(binary.BigEndian.Uint32(schema[46:]))
	if size < trailer || size > len(schema) {
		return nil
	}
	schema = schema[:size]
	if binary.BigEndian.Uint16(schema[len(schema)-trailer:]) != 1 {
		return nil
	}
	return schema[len(schema)-trailer+2 : len(schema)-28]
}

// The final translated column contributes a source operand and a result
// expression. Its external field entry describes the computed result.
func appendTranslation(table []byte, fields int) []byte {
	be := binary.BigEndian
	n := int(be.Uint16(table[16:]))
	end := 32 + n*96
	if n == 0 || n >= 0xffff || len(table) != end+4+64*fields {
		return nil
	}
	table[end-96+60] = 2
	result := bytes.Clone(table[end-96 : end])
	be.PutUint32(result, 0x10000|uint32(n))
	result[60] = 0x0b
	be.PutUint32(result[64:], 0x70001)
	out := make([]byte, len(table)+96)
	copy(out, table[:end])
	copy(out[end:], result)
	copy(out[end+96:], table[end:])
	be.PutUint32(out, uint32(len(out)))
	be.PutUint16(out[16:], uint16(n+1))
	external := out[end+96+2+32*(fields-1):]
	be.PutUint16(external, 0)
	be.PutUint16(external[2:], 5)
	be.PutUint16(external[4:], be.Uint16(result[36:]))
	be.PutUint16(out[len(out)-32:], uint16(n+1))
	return out
}

func mappedExpressions(compiled []byte, columns []mappedColumn) []byte {
	be := binary.BigEndian
	n := len(columns)
	for _, col := range columns {
		if col.fixedView || col.padding != 0 {
			return nil // These conversions use the compact 0102 field table.
		}
	}
	mapping := make([]byte, 32*n)
	for i, c := range columns {
		be.PutUint16(mapping[i*32:], uint16(c.source))
	}
	table := projectedExpressions(compiled, n, mapping)
	if table == nil {
		return nil
	}
	external := 32 + 96*n
	internal := external + 2 + 32*n
	for i, c := range columns {
		if c.narrow != 0 {
			width := uint16(c.narrow)
			row := table[32+i*96:]
			be.PutUint16(row[36:], width)
			row[60] = 2
			be.PutUint16(table[external+2+32*i+4:], width)
			be.PutUint16(table[internal+2+32*i+4:], width)
		}
		if c.start == 0 {
			continue
		}
		width := uint16(c.end - c.start + 1)
		row := table[32+i*96:]
		be.PutUint32(row[4:], uint32(c.start))
		be.PutUint32(row[8:], uint32(c.end))
		be.PutUint16(row[36:], width)
		row[38], row[60] = 0, 2
		out, in := table[external+2+32*i:], table[internal+2+32*i:]
		be.PutUint16(out, 0)
		be.PutUint16(out[2:], 5)
		be.PutUint16(out[4:], width)
		out[6] = 0
		be.PutUint16(in[4:], width)
		in[6] = 0
	}
	return table
}

// The simple N projection selects a prefix of whole physical fields, in
// order. Selection expressions and conversions have other 0103 layouts.
func inheritedPrefixFormat(base, logical RecordFormat) ([]byte, error) {
	for _, format := range []RecordFormat{base, logical} {
		if format.Data == nil || format.Data.Size() < 127 || format.Data.Size() > 1<<24-pageSize {
			return nil, nil
		}
	}
	src, err := star.ReadAll(base.Data)
	if err != nil {
		return nil, err
	}
	dst, err := star.ReadAll(logical.Data)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	n := int(be.Uint16(dst[125:]))
	if mappedColumns(src, dst) != nil {
		return dst, nil
	}
	if n == 0 || n > int(be.Uint16(src[125:])) {
		return nil, nil
	}
	a, b := 127, 127
	for i := range n {
		if a > len(src)-35 || b > len(dst)-35 {
			return nil, fmt.Errorf("ibmi save: truncated projected field")
		}
		left, right := int(be.Uint16(src[a:])), int(be.Uint16(dst[b:]))
		if left < 35 || right < 35 || left > len(src)-a || right > len(dst)-b {
			return nil, fmt.Errorf("ibmi save: invalid projected field size")
		}
		shortTail := i == n-1 && n == int(be.Uint16(src[125:])) && be.Uint16(src[a+22:]) == 4 &&
			be.Uint16(dst[b+29:]) > 0 && be.Uint16(dst[b+29:]) < be.Uint16(src[a+29:]) &&
			bytes.Equal(src[a+31:a+35], dst[b+31:b+35])
		if !bytes.Equal(src[a+12:a+22], dst[b+2:b+12]) || !bytes.Equal(src[a+22:a+24], dst[b+22:b+24]) ||
			!bytes.Equal(src[a+25:a+29], dst[b+25:b+29]) || (!shortTail && !bytes.Equal(src[a+29:a+35], dst[b+29:b+35])) {
			return nil, nil
		}
		a += left
		b += right
	}
	return dst, nil
}
