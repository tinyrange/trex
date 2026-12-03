package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// A memberless physical file and a logical file can share one record format.
// Their 1950 directories have distinct pointer subtypes and ownership.
type sharedFilePlacement struct {
	physical, format, dataDirectory, formatDirectory uint64
	logicals                                         []uint64
}

type sharedFiles struct {
	physical, format, dataDirectory, formatDirectory []byte
	logicals                                         [][]byte
	physicalTag                                      int
	logicalTags                                      []int
}

// hasOtherLogicalDependent looks for another qualified base-file binding in
// this save, including additional base files in a multi-file logical.
func hasOtherLogicalDependent(files []DatabaseFile, physical DatabaseFile, selected map[string]bool) (bool, error) {
	for _, f := range files {
		if f.Library == physical.Library && selected[f.Name] || f.Description == nil || f.Description.Size() < 0x420 {
			continue
		}
		var kind [1]byte
		if _, err := star.ReadFullAt(f.Description, kind[:], 0); err != nil {
			return false, err
		}
		if kind[0]&0xe0 != 0xe0 {
			continue
		}
		d, err := star.ReadAll(f.Description)
		if err != nil {
			return false, err
		}
		for at := 0x360; at+20 <= len(d); {
			match := bytes.Index(d[at:], physical.RawName[:10])
			if match < 0 {
				break
			}
			pos := at + match
			if pos+20 <= len(d) && textIdentifier(d[pos+10:pos+20]) == physical.Library &&
				binary.BigEndian.Uint64(d[pos-40:])&segmentOffsetMask == 0x1900 {
				return true, nil
			}
			at = pos + 1
		}
	}
	return false, nil
}

func (f DatabaseFile) restoreSharedFiles(logicals []DatabaseFile, p sharedFilePlacement, library, owner, formatOwner, directoryOwner, tod uint64, opt physicalRestoreOptions) (*sharedFiles, error) {
	if !f.standalone || len(f.Formats) != 1 || f.Description == nil || f.Description.Size() < 0x420 || f.Description.Size() > 1<<20 ||
		f.Formats[0].Data == nil || f.Formats[0].Data.Size() > 1<<24-pageSize || len(logicals) == 0 || len(logicals) > 65534 || len(logicals) != len(p.logicals) {
		return nil, nil
	}
	used := map[uint64]bool{0: true, library: true, owner: true, formatOwner: true, directoryOwner: true}
	all := append([]uint64{p.physical, p.format, p.dataDirectory, p.formatDirectory}, p.logicals...)
	for _, addr := range all {
		if used[addr] || addr&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: overlapping or unaligned shared file placement")
		}
		used[addr] = true
	}
	if directoryOwner == 0 || directoryOwner&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid sharing directory owner")
	}
	opt.dataDirectory, opt.formatDirectory = p.dataDirectory, p.formatDirectory
	primary, format, err := f.restorePhysical(p.physical, p.format, library, owner, formatOwner, tod, opt)
	if err != nil || primary == nil {
		return nil, err
	}
	schema, err := star.ReadAll(f.Formats[0].Data)
	if err != nil {
		return nil, err
	}
	desc, err := star.ReadAll(f.Description)
	if err != nil {
		return nil, err
	}
	link := len(desc) - 0x98
	r := &sharedFiles{physical: primary, format: format, physicalTag: link &^ 15}
	var entries []uint64
	for i, logical := range logicals {
		addr := p.logicals[i]
		body, tag, err := f.logicalBody(logical, desc, schema, primary[pageSize:], p.physical, p.format)
		if err != nil || body == nil {
			return nil, err
		}
		r.logicals = append(r.logicals, logical.databasePrimary(body, addr, library, owner, tod))
		r.logicalTags = append(r.logicalTags, tag)
		entries = append(entries, addr+0x1900)
	}
	r.dataDirectory = fileSharingDirectory(false, p.dataDirectory, directoryOwner, tod, entries)
	r.formatDirectory = fileSharingDirectory(true, p.formatDirectory, directoryOwner, tod, append([]uint64{p.physical + 0x1930}, entries...))
	return r, nil
}

func (f DatabaseFile) logicalBody(logical DatabaseFile, baseDesc, baseSchema, baseBody []byte, physical, format uint64) ([]byte, int, error) {
	if !logical.standalone || f.Library != logical.Library || f.Owner != logical.Owner || f.Group != logical.Group ||
		len(logical.Formats) != 1 || logical.Description == nil ||
		logical.Description.Size() < 0x420 || logical.Description.Size() > 1<<20 || len(logical.RawName) != 30 ||
		logical.Formats[0].Data == nil || logical.Formats[0].Data.Size() < 127 || logical.Formats[0].Data.Size() > 1<<24-pageSize {
		return nil, 0, nil
	}
	d, err := star.ReadAll(logical.Description)
	if err != nil {
		return nil, 0, err
	}
	be := binary.BigEndian
	keys := int(be.Uint16(d[8:]))
	at := int(be.Uint32(d[0x14c:]))
	keyLen := 2 + 4*keys
	// A single base binding declares the table immediately preceding its key list.
	if at > len(d)-0xc0 || at < 0 {
		return nil, 0, nil
	}
	tableLen := int(be.Uint32(d[at+0x67:]))
	keyStart := int(be.Uint32(d[0x154:]))
	selected := keyStart > 0x360
	if tableLen < 6 || tableLen > 1<<24 || be.Uint16(d)&^0xc0 != 0xe228 || keys == 0 || keyStart < 0x360 || at != keyStart+16*keys || len(d)-at != 0xc0 ||
		be.Uint32(d[18:]) != uint32(keyLen) || be.Uint64(d[0xe8:]) != 0 || be.Uint64(d[0xf8:]) != 0 {
		return nil, 0, nil
	}
	bind := d[at:]
	if textIdentifier(bind[48:58]) != f.Name || textIdentifier(bind[58:68]) != f.Library ||
		textIdentifier(bind[68:78]) != logical.Formats[0].Name ||
		be.Uint32(bind[0x63:]) != uint32(len(d)) ||
		be.Uint64(bind[8:])&segmentOffsetMask != 0x1900 {
		return nil, 0, nil
	}
	logicalFormat, err := star.ReadAll(logical.Formats[0].Data)
	if err != nil {
		return nil, 0, err
	}
	if bind[78] != 0xc2 || !bytes.Equal(baseSchema, logicalFormat) {
		return nil, 0, nil
	}
	link := len(baseDesc) - 0x98
	if !bytes.Equal(baseDesc[link:link+8], bind[40:48]) {
		return nil, 0, nil
	}
	table := []byte{0, 0, 0, 6, 0, 0}
	var rules []logicalSelection
	if selected {
		if be.Uint32(d[0x150:]) != 0x360 {
			return nil, 0, nil
		}
		rules, err = readLogicalSelections(d[0x360:keyStart], 1)
		if err != nil || rules == nil {
			return nil, 0, err
		}
		count := int(be.Uint16(baseSchema[125:]))
		fields, err := selectionFields(baseSchema, count)
		if err != nil {
			return nil, 0, err
		}
		table = inheritedFields(baseBody[len(baseDesc):], count)
		if table == nil {
			return nil, 0, nil
		}
		table = rules[0].bind(fields, table)
		if len(table) != tableLen || !rules[0].collectKeys(d[keyStart:at], table, fields) {
			return nil, 0, nil
		}
	} else if tableLen != len(table) {
		// The logical file presents every field of the same record format
		// in the external representation already compiled for its base.
		start := int(be.Uint32(baseDesc[len(baseDesc)-0x5d:]))
		length := int(be.Uint32(baseDesc[len(baseDesc)-0x59:]))
		if length != tableLen || start < len(baseDesc) || start > len(baseBody)-length {
			return nil, 0, nil
		}
		table = baseBody[start : start+length]
		if be.Uint16(table[4:]) != 0x0102 || be.Uint32(table) != uint32(length) {
			return nil, 0, nil
		}
	}
	clear(d[0x290:0x2a4])
	copy(d[0x290:0x292], bind[0x77:0x79])
	be.PutUint64(bind[8:], physical+0x1910)
	be.PutUint64(bind[40:], format+0x1900)
	body := append(d, table...)
	if selected {
		body = append(body, make([]byte, (-len(body))&15)...)
	}
	if uint32(len(body)) != be.Uint32(d[14:]) || be.Uint32(bind[0x6b:]) != uint32(len(body)) || be.Uint32(bind[0x6f:]) != uint32(keyLen) {
		return nil, 0, nil
	}
	keyList := logicalKeyList(d[keyStart:at], int(be.Uint16(logicalFormat[125:])))
	if keyList == nil {
		return nil, 0, nil
	}
	body = append(body, keyList...)
	if selected {
		body, err = appendLogicalSelections(body, rules)
		if err != nil || body == nil {
			return nil, 0, err
		}
	}
	if uint32(len(body)) != be.Uint32(d[0x15c:]) {
		return nil, 0, nil
	}
	return body, at, nil
}

func logicalKeyList(rows []byte, fields int) []byte {
	be := binary.BigEndian
	keys := be.AppendUint16(nil, uint16(len(rows)/16))
	for i := 0; i < len(rows); i += 16 {
		key := rows[i : i+16]
		n := int(be.Uint16(key[11:]))
		if n == 0 || n > fields || key[10] != 0 || key[13]&^0xc0 != 1 || key[14] != 0 || key[15] != 0 {
			return nil
		}
		keys = append(keys, key[11:13]...)
		keys = be.AppendUint16(keys, uint16(key[13]&0xc0))
	}
	return keys
}

// projectedFields compiles simple projections from the field names in the
// saved logical format. A renamed column retains its base name at offset 2.
func projectedFields(base, logical, compiled []byte) ([]byte, error) {
	be := binary.BigEndian
	if len(compiled) < 172 || len(base) < 127 || len(logical) < 127 {
		return nil, fmt.Errorf("ibmi save: truncated projection format")
	}
	nextField := func(data []byte, pos int) ([]byte, error) {
		if pos > len(data)-35 {
			return nil, fmt.Errorf("ibmi save: truncated projection field")
		}
		size := int(be.Uint16(data[pos:]))
		if size < 35 || size > len(data)-pos {
			return nil, fmt.Errorf("ibmi save: invalid projection field length")
		}
		return data[pos : pos+size], nil
	}
	type sourceField struct {
		ordinal      int
		field, entry []byte
	}
	fields := map[string]sourceField{}
	pos := 127
	count := int(be.Uint16(base[125:]))
	if count > (len(compiled)-172)/16 {
		return nil, fmt.Errorf("ibmi save: truncated compiled physical fields")
	}
	for i := range count {
		field, err := nextField(base, pos)
		if err != nil {
			return nil, err
		}
		name := string(field[12:22])
		if _, dup := fields[name]; dup {
			return nil, nil
		}
		fields[name] = sourceField{i + 1, field, compiled[172+i*16 : 172+(i+1)*16]}
		pos += len(field)
	}
	count = int(be.Uint16(logical[125:]))
	table := make([]byte, 8+count*32)
	be.PutUint32(table, uint32(len(table)))
	be.PutUint16(table[4:], 0x0102)
	be.PutUint16(table[6:], uint16(count))
	pos = 127
	for i := range count {
		field, err := nextField(logical, pos)
		if err != nil {
			return nil, err
		}
		src, ok := fields[string(field[2:12])]
		if !ok || !bytes.Equal(src.field[22:24], field[22:24]) || !bytes.Equal(src.field[29:35], field[29:35]) {
			return nil, nil
		}
		// In this representation the character, binary and decimal columns
		// keep the physical field's external width and precision.
		switch be.Uint16(field[22:]) {
		case 0, 1, 2, 3, 4:
			writeExternalField(table[8+i*32:], src.ordinal, field, src.entry)
		default:
			return nil, nil
		}
		pos += len(field)
	}
	return table, nil
}

func fileSharingDirectory(format bool, address, owner, tod uint64, entries []uint64) []byte {
	label := "FILE DATA-SHARING DIRECTORY"
	kind := uint16(1)
	if format {
		label, kind = "FORMAT-SHARING DIRECTORY", 5
	}
	return databaseSharingDirectory(label, kind, address, owner, tod, entries)
}

func databaseSharingDirectory(label string, kind uint16, address, owner, tod uint64, entries []uint64) []byte {
	name := bytes.Repeat([]byte{0x40}, 30)
	for i, ch := range label {
		name[i], _ = charmap.CodePage037.EncodeRune(ch)
	}
	body := make([]byte, 16+16*len(entries))
	be := binary.BigEndian
	be.PutUint16(body, 0xff)
	be.PutUint16(body[2:], uint16(len(entries)))
	be.PutUint16(body[4:], kind)
	for i, ptr := range entries {
		be.PutUint64(body[24+16*i:], ptr)
	}
	data := databaseSpace(0x1950, name, body, address, 0, owner, 0xff1c, tod)
	be.PutUint32(data[4:], 0x03800090)
	be.PutUint16(data[66:], 0x8000)
	return data
}

func memberConstraintDirectory(address, owner, created, updated uint64, handles []uint64) []byte {
	data := databaseSharingDirectory("CONSTRAINT-INDEX DIRECTORY", 9, address, owner, created, handles)
	binary.BigEndian.PutUint64(data[0x80:], updated)
	binary.BigEndian.PutUint16(data[pageSize+2:], uint16(len(handles)-1))
	binary.BigEndian.PutUint64(data[pageSize+8:], uint64(len(handles)))
	return data
}
