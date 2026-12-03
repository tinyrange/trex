package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/storage"
	"github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// DocumentLibraryEntry connects a QDOC catalog path to its saved *DOC or
// *FLR primary. A top-level folder has an empty Parent.
type DocumentLibraryEntry struct {
	Name, Parent, Description, Owner string
	Calendar                         uint64
	Object                           Object
}

func documentAttributes(attr star.File) (name, parent, description string, err error) {
	var data [156]byte
	if attr.Size() != int64(len(data)) {
		return "", "", "", fmt.Errorf("ibmi save: invalid DLO attribute size")
	}
	if _, err = star.ReadFullAt(attr, data[:], 0); err != nil {
		return
	}
	if binary.BigEndian.Uint32(data[:]) != 1 || binary.BigEndian.Uint32(data[4:]) != 140 {
		return "", "", "", fmt.Errorf("ibmi save: invalid DLO attribute record")
	}
	decode := func(raw []byte) string {
		out, _ := charmap.CodePage037.NewDecoder().Bytes(bytes.TrimRight(raw, "\x40\x00"))
		return string(out)
	}
	name, parent, description = decode(data[16:36]), decode(data[36:99]), decode(data[99:143])
	if name == "" || strings.Contains(name, "/") {
		return "", "", "", fmt.Errorf("ibmi save: invalid DLO name")
	}
	if parent == "*NONE" {
		parent = ""
	}
	return
}

func (a *Archive) DocumentLibraryEntries() ([]DocumentLibraryEntry, error) {
	type key struct {
		group int
		typ   uint16
		name  string
	}
	objects := map[key]Object{}
	for _, o := range a.Objects {
		if o.Type != 0x190e && o.Type != 0x1912 {
			continue
		}
		k := key{o.Group, o.Type, string(o.RawName)}
		if _, ok := objects[k]; ok {
			return nil, fmt.Errorf("ibmi save: duplicate DLO primary %s", o.Name)
		}
		objects[k] = o
	}
	if len(objects) == 0 {
		return nil, nil
	}
	var result []DocumentLibraryEntry
	for _, typ := range []uint16{0x1912, 0x190e} {
		err := a.visitRS540Attributes(typ, func(source catalogSource, record []byte, attr star.File) error {
			k := key{source.group, typ, string(record[:30])}
			o, ok := objects[k]
			if !ok || len(o.Sections) != 1 || o.Sections[0].Data == nil {
				return fmt.Errorf("ibmi save: missing DLO primary %s", identifier(record[:30]))
			}
			name, parent, description, err := documentAttributes(attr)
			if err != nil {
				return err
			}
			s := o.Sections[0]
			var header [66]byte
			if _, err := star.ReadFullAt(s.Data, header[:], 0); err != nil {
				return err
			}
			var link [36]byte
			if _, err := star.ReadFullAt(s.Data, link[:], 0xa00); err != nil {
				return err
			}
			if binary.BigEndian.Uint64(header[8:]) != s.Address || binary.BigEndian.Uint64(header[24:]) != s.Address+0x200 ||
				binary.BigEndian.Uint16(header[34:]) != typ || !bytes.Equal(header[36:66], record[:30]) {
				return fmt.Errorf("ibmi save: DLO primary %s does not match catalog", o.Name)
			}
			raw, _ := charmap.CodePage037.NewDecoder().Bytes(bytes.TrimRight(link[24:36], "\x40\x00"))
			if string(raw) != name {
				return fmt.Errorf("ibmi save: DLO name disagrees with catalog for %s", o.Name)
			}
			at := int64(0x510)
			if typ == 0x1912 {
				at = 0x480
			}
			var calendar [8]byte
			if _, err := star.ReadFullAt(s.Data, calendar[:], at); err != nil {
				return err
			}
			result = append(result, DocumentLibraryEntry{Name: name, Parent: parent, Description: description, Owner: textIdentifier(record[32:62]), Calendar: binary.BigEndian.Uint64(calendar[:]), Object: o})
			delete(objects, k)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(objects) != 0 {
		return nil, fmt.Errorf("ibmi save: uncataloged document library object")
	}
	return result, nil
}

// DocumentPlacement identifies both sides of the filed-document relationship.
// Calendar values are eight big-endian bytes: year, month, day, hour, minute,
// second and hundredths. The filed date and the last-use TOD are independent.
type DocumentPlacement struct {
	Address, Parent, Library, Owner  uint64
	Calendar, ParentCalendar         uint64
	Updated, Filed, LastUsed         uint64
	ObjectName, System, ParentSystem string
}

func documentName(s string, width int) ([]byte, error) {
	if len(s) == 0 || len(s) > width || strings.TrimSpace(s) != s {
		return nil, fmt.Errorf("ibmi save: invalid document system name %q", s)
	}
	raw, err := charmap.CodePage037.NewEncoder().Bytes([]byte(s))
	if err != nil {
		return nil, err
	}
	return append(raw, bytes.Repeat([]byte{0x40}, width-len(raw))...), nil
}

// Rebind the two identities in the DIA profile, retaining its index and
// descriptive properties. All lengths include their two-byte length field.
func refileDIA(profile []byte, oldID, oldChange, calendar uint64, system []byte, contentDate []byte) error {
	be := binary.BigEndian
	record := func(b []byte) ([]byte, bool) {
		if len(b) < 5 {
			return nil, false
		}
		n := int(be.Uint16(b))
		if n < 5 || n > len(b) {
			return nil, false
		}
		return b[:n], true
	}
	root, ok := record(profile)
	if !ok || !bytes.Equal(root[2:5], []byte{0xca, 3, 1}) {
		return fmt.Errorf("ibmi save: invalid DIA profile")
	}
	var identity, change, modified []byte
	for groups := root[5:]; len(groups) > 0; {
		group, ok := record(groups)
		if !ok || group[2] != 0xca || group[4] != 1 {
			return fmt.Errorf("ibmi save: malformed DIA property group")
		}
		for fields := group[5:]; len(fields) > 0; {
			f, ok := record(fields)
			if !ok {
				return fmt.Errorf("ibmi save: malformed DIA property")
			}
			if group[3] == 4 && bytes.Equal(f[2:5], []byte{0xc7, 0x20, 0x41}) {
				if identity != nil || len(f) < 17 || f[5] != 10 || f[6] != 1 || be.Uint64(f[7:]) != oldID ||
					int(f[15])+15 != len(f) || f[16] != 2 {
					return fmt.Errorf("ibmi save: malformed DIA document identifier")
				}
				identity = f
			}
			if group[3] == 4 && bytes.Equal(f[2:5], []byte{0xc7, 8, 1}) {
				if modified != nil || len(f) != 11 {
					return fmt.Errorf("ibmi save: malformed DIA modification date")
				}
				modified = f
			}
			if group[3] == 5 && bytes.Equal(f[2:5], []byte{0xc7, 0x40, 1}) {
				if change != nil || len(f) != 13 || be.Uint64(f[5:]) != oldChange {
					return fmt.Errorf("ibmi save: malformed DIA change date")
				}
				change = f
			}
			fields = fields[len(f):]
		}
		groups = groups[len(group):]
	}
	if identity == nil || change == nil {
		return fmt.Errorf("ibmi save: incomplete DIA identity")
	}
	if contentDate != nil {
		if modified == nil || len(contentDate) != 6 {
			return fmt.Errorf("ibmi save: incomplete DIA modification date")
		}
		copy(modified[5:], contentDate)
	}
	be.PutUint64(identity[7:], calendar)
	// Folders carry their current node in the identifier. A filed shell
	// document retains the sending node alongside the new calendar value.
	if system != nil {
		if len(system) != len(identity)-17 {
			return fmt.Errorf("ibmi save: incompatible DIA node width")
		}
		copy(identity[17:], system)
	}
	be.PutUint64(change[5:], calendar)
	return nil
}

// documentHeader binds the common object header and tagged filing links.
func (e DocumentLibraryEntry) documentHeader(p DocumentPlacement) ([]byte, error) {
	o := e.Object
	if o.Release != 0x4100 || len(o.Sections) != 1 || p.Calendar == 0 || (e.Parent != "" && p.ParentCalendar == 0) {
		return nil, fmt.Errorf("ibmi save: invalid RS540 filing identity")
	}
	for _, a := range []uint64{p.Address, p.Parent, p.Library, p.Owner} {
		if a == 0 || a&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: invalid document placement")
		}
	}
	if p.Address == p.Parent || p.Address == p.Library {
		return nil, fmt.Errorf("ibmi save: aliased document placement")
	}
	name, err := documentName(p.ObjectName, 10)
	if err != nil {
		return nil, err
	}
	system, err := documentName(p.System, 8)
	if err != nil {
		return nil, err
	}
	parent, err := documentName(p.ParentSystem, 8)
	if err != nil {
		return nil, err
	}
	s := o.Sections[0]
	if s.Address == 0 || s.Address&segmentOffsetMask != 0 || s.Data == nil || s.Data.Size() != int64(s.LogicalSize) || s.LogicalSize < pageSize || s.LogicalSize%pageSize != 0 || s.LogicalSize > 1<<24 {
		return nil, fmt.Errorf("ibmi save: invalid document section")
	}
	h := make([]byte, pageSize)
	if _, err := star.ReadFullAt(s.Data, h, 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint16(h) != 1 || uint32(be.Uint16(h[2:]))*512 != s.LogicalSize || be.Uint32(h[4:]) != 0x038000b0 ||
		be.Uint64(h[8:]) != s.Address || be.Uint64(h[24:]) != s.Address+0x200 || be.Uint16(h[34:]) != o.Type || !bytes.Equal(h[36:66], o.RawName) ||
		be.Uint64(h[0x70:]) != s.Address || be.Uint32(h[0x200:]) != 0xc3c80200 ||
		be.Uint64(h[0x3f8:]) != s.Address+0x1900 || be.Uint64(h[0xa08:])&segmentOffsetMask != 0x19ff ||
		be.Uint64(h[0x321:]) != be.Uint64(h[0x3a8:]) {
		return nil, fmt.Errorf("ibmi save: unexpected filed document layout")
	}
	be.PutUint64(h[8:], p.Address)
	be.PutUint64(h[24:], p.Address+0x200)
	copy(h[36:66], bytes.Repeat([]byte{0x40}, 30))
	copy(h[36:], name)
	be.PutUint64(h[0x58:], p.Owner)
	be.PutUint64(h[0x68:], p.Library)
	be.PutUint64(h[0x70:], p.Address)
	be.PutUint64(h[0x80:], p.Updated)
	be.PutUint32(h[0xa4:], 0)
	clear(h[0xce:0xe0])
	be.PutUint16(h[0xf0:], 1)
	be.PutUint64(h[0x321:], p.LastUsed)
	be.PutUint64(h[0x398:], p.Filed)
	be.PutUint64(h[0x3a8:], p.LastUsed)
	be.PutUint64(h[0x3f8:], p.Address+0x1900)
	be.PutUint64(h[0xa08:], p.Parent+0x19ff)
	be.PutUint64(h[0xa10:], p.ParentCalendar)
	copy(h[0xa2c:], parent)
	if o.Type == 0x1912 {
		copy(h[0x488:], system)
	} else {
		copy(h[0x518:], system)
	}
	return h, nil
}

// RestoreDocument reconstructs the RS540 shell-document primary from its save.
// The document content following the first page is borrowed from the original.
func (e DocumentLibraryEntry) RestoreDocument(p DocumentPlacement) (storage.Reader, []int, error) {
	if e.Object.Type != 0x190e {
		return nil, nil, fmt.Errorf("ibmi save: expected a shell document")
	}
	h, err := e.documentHeader(p)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint32(h[0x400:]) != 0xc4c80400 {
		return nil, nil, fmt.Errorf("ibmi save: unexpected document header")
	}
	oldID := be.Uint64(h[0x510:])
	if err := refileDIA(h[0xc00:0xe00], oldID, oldID, p.Calendar, nil, nil); err != nil {
		return nil, nil, err
	}
	be.PutUint32(h[0xa4:], 1)
	h[0x4e2] = 0
	be.PutUint64(h[0x510:], p.Calendar)
	h[0x529] |= 1
	be.PutUint64(h[0x5c6:], p.Calendar)
	clear(h[0x7d8:0x7e0])
	s := e.Object.Sections[0]
	data, err := storage.Compose(storage.Range{Source: bytes.NewReader(h), Length: pageSize}, storage.Range{Source: s.Data, Offset: pageSize, Length: s.Data.Size() - pageSize})
	return data, []int{0x3f0, 0xa00}, err
}

// Rebuild the active entries in a folder's 256-byte child directory. The
// original unused slots survive the restore but carry no tagged references.
func rebuildFolderRows(body []byte, children []storage.Reader, parentID uint64) ([]int, error) {
	be := binary.BigEndian
	if len(body) < 0xc00 {
		return nil, fmt.Errorf("ibmi save: truncated folder directory")
	}
	base := int64(be.Uint32(body[0x424:])) + 0x200
	stride := int(be.Uint16(body[0x420:]))
	capacity := int64(be.Uint32(body[0x428:]))
	count := int64(be.Uint32(body[0x42c:]))
	if stride != 256 || base < 0xc00 || base > int64(len(body)) || capacity > int64(len(body))-base || capacity%int64(stride) != 0 || count > capacity/int64(stride) || int64(len(children)) > count {
		return nil, fmt.Errorf("ibmi save: invalid folder directory geometry")
	}
	byName := make(map[string][]byte, len(children))
	for _, child := range children {
		if child == nil || child.Size() < pageSize {
			return nil, fmt.Errorf("ibmi save: short filed child")
		}
		var h [0xa40]byte
		if _, err := star.ReadFullAt(child, h[:], 0); err != nil {
			return nil, err
		}
		addr := be.Uint64(h[8:])
		if addr == 0 || addr&segmentOffsetMask != 0 || be.Uint64(h[0xa08:]) != parentID+0x19ff ||
			be.Uint64(h[0xa10:]) != be.Uint64(body[0x480:]) || be.Uint64(h[0x3f8:]) != addr+0x1900 || child.Size() != int64(be.Uint16(h[2:]))*512 {
			return nil, fmt.Errorf("ibmi save: child belongs to a different folder or allocation")
		}
		name := string(h[0xa18:0xa24])
		if byName[name] != nil {
			return nil, fmt.Errorf("ibmi save: duplicate folder child")
		}
		byName[name] = h[:]
	}
	var tags []int
	written, folders := 0, 0
	for i := 0; i < int(count); i++ {
		source := body[int(base)+i*stride : int(base)+(i+1)*stride]
		name := string(source[16:28])
		h := byName[name]
		if h == nil {
			continue
		}
		var id, summary int
		switch be.Uint16(h[34:]) {
		case 0x1912:
			id, summary = 0x480, 0x4b0
			folders++
		case 0x190e:
			id, summary = 0x510, 0x560
		default:
			return nil, fmt.Errorf("ibmi save: unsupported filed child type")
		}
		if source[0x4c] != h[0x400] {
			return nil, fmt.Errorf("ibmi save: folder child kind mismatch")
		}
		at := int(base) + written*stride
		row := body[at : at+stride]
		copy(row, source)
		be.PutUint64(row[8:], be.Uint64(h[0x3f8:]))
		copy(row[0x38:0x40], h[id+8:id+16])
		copy(row[0x40:0x48], h[id:id+8])
		be.PutUint32(row[0x48:], be.Uint32(h[0x208:]))
		copy(row[0x50:0xe0], h[summary:summary+0x90])
		tags = append(tags, at)
		delete(byName, name)
		written++
	}
	if len(byName) != 0 {
		return nil, fmt.Errorf("ibmi save: child not listed in folder save")
	}
	be.PutUint32(body[0x42c:], uint32(written))
	be.PutUint32(body[0x4a8:], uint32(2+folders))
	return tags, nil
}

// RestoreFolder files the supplied children from this RS540 folder's save.
// The caller supplies complete restored children, including their filed names.
func (e DocumentLibraryEntry) RestoreFolder(p DocumentPlacement, children []storage.Reader, changedCalendar uint64) (storage.Reader, []int, error) {
	if e.Object.Type != 0x1912 {
		return nil, nil, fmt.Errorf("ibmi save: expected an RS540 folder")
	}
	h, err := e.documentHeader(p)
	if err != nil {
		return nil, nil, err
	}
	be := binary.BigEndian
	if be.Uint32(h[0x400:]) != 0xc6c80400 {
		return nil, nil, fmt.Errorf("ibmi save: unexpected subfolder header")
	}
	oldID, oldChange := be.Uint64(h[0x480:]), be.Uint64(h[0x516:])
	// VNODE table slots belong to the running IFS. Cold folders have neither
	// slot. A lookup can establish the destination system's cached bindings.
	clear(h[0xe8:0xf0])
	clear(h[0x3d0:0x3e0])
	var content []byte
	if changedCalendar != 0 {
		h[0x206] &^= 2
		var stamp [8]byte
		be.PutUint64(stamp[:], changedCalendar)
		content = stamp[:6]
		copy(h[0x4da:0x4e0], content)
		copy(h[0x4c2:0x4c4], stamp[6:])
		be.PutUint64(h[0x524:], p.Filed)
		be.PutUint32(h[0xa4:], 1)
	} else {
		changedCalendar = p.Calendar
	}
	if err := refileDIA(h[0xc00:0xe00], oldID, oldChange, p.Calendar, h[0x488:0x490], content); err != nil {
		return nil, nil, err
	}
	be.PutUint64(h[0x480:], p.Calendar)
	be.PutUint64(h[0x516:], changedCalendar)
	body, err := star.ReadAll(e.Object.Sections[0].Data)
	if err != nil {
		return nil, nil, err
	}
	copy(body, h)
	tags, err := rebuildFolderRows(body, children, p.Address)
	if err != nil {
		return nil, nil, err
	}
	return &star.Bytes{Data: body}, append([]int{0x3f0, 0xa00}, tags...), nil
}
