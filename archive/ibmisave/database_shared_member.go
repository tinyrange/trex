package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
)

// Linked key descriptions in a populated RS540 physical member are packed
// consecutively, but their links order them by access path. Different
// descriptions may refer to the same index. Each carries its own key method.
func relocateMemberKeyChain(h []byte, saved, placed uint64, bindings map[uint64]uint64) error {
	be := binary.BigEndian
	extent := be.Uint64(h[0x118:]) - placed
	free := be.Uint64(h[0x1e0:]) - placed
	count := be.Uint64(h[0x1a8:])
	if extent > uint64(len(h))-32 || free > uint64(len(h)) || free < extent+32 ||
		count == 0 || count > (free-extent-32)/0x50 {
		return fmt.Errorf("ibmi save: invalid member access-path allocation")
	}
	next := make(map[uint64]uint64, count)
	end := extent + 32
	for range count {
		if free-end < 0x50 {
			return fmt.Errorf("ibmi save: truncated member access-path description")
		}
		block := h[end:free]
		size := be.Uint64(block[8:])
		if size <= 0x50 || size%8 != 0 || size > free-end || be.Uint64(block[40:]) != saved+end+0x50 {
			return fmt.Errorf("ibmi save: invalid member access-path description at %#x", end)
		}
		index := be.Uint64(block[16:])
		dest := bindings[index]
		if index == 0 || dest == 0 || (index|dest|be.Uint64(block[24:]))&segmentOffsetMask != 0 {
			return fmt.Errorf("ibmi save: invalid member access-path binding for %#x", index)
		}
		ptr := be.Uint64(block)
		next[saved+end] = ptr
		if ptr != 0 {
			be.PutUint64(block, placed+(ptr-saved))
		}
		be.PutUint64(block[16:], dest)
		be.PutUint64(block[24:], 0) // temporary object for this open access path
		be.PutUint64(block[40:], placed+end+0x50)
		end += size
	}
	if end != free {
		return fmt.Errorf("ibmi save: incorrect member access-path count")
	}
	head := be.Uint64(h[0x1a0:])
	unique := be.Uint64(h[0x1c0:])
	if unique != 0 {
		if _, ok := next[unique]; !ok {
			return fmt.Errorf("ibmi save: missing unique member access path")
		}
		be.PutUint64(h[0x1c0:], placed+(unique-saved))
	}
	be.PutUint64(h[0x1a0:], placed+(head-saved))
	for head != 0 {
		link, ok := next[head]
		if !ok {
			return fmt.Errorf("ibmi save: invalid or cyclic member access-path link")
		}
		delete(next, head)
		head = link
	}
	if len(next) != 0 {
		return fmt.Errorf("ibmi save: unreachable member access-path description")
	}
	return nil
}

// Restoring a distributed file initializes its access paths in
// physical key-block order. The second set of comparison methods follows
// the permanent key blocks. Only the resident part is stored in the 0b90
// segment, even when the last comparison crosses that page boundary.
func rebuildMemberKeys(h []byte, base uint64, savedIndexes map[uint64]bool) error {
	be := binary.BigEndian
	first := be.Uint64(h[0x118:]) - base + 32
	end := be.Uint64(h[0x1e0:]) - base
	if first >= end || end > uint64(len(h)) {
		return fmt.Errorf("ibmi save: invalid rebuilt key area")
	}
	live := bytes.Clone(h[first:end])
	// Unique paths form the prefix in allocation order. Duplicate paths
	// follow in reverse allocation order. A save taken before the first
	// open may still have its unique paths in the opposite order.
	var unique, duplicate []uint64
	for off := first; off < end; {
		block := h[off:end]
		size := be.Uint64(block[8:])
		if size < 0x50 || size > uint64(len(block)) {
			return fmt.Errorf("ibmi save: invalid rebuilt key description")
		}
		if be.Uint64(block[0x20:])&0x02000000 != 0 {
			unique = append(unique, off)
		} else {
			duplicate = append(duplicate, off)
		}
		off += size
	}
	var head, uniqueTail uint64
	for _, off := range duplicate {
		be.PutUint64(h[off:], head)
		head = base + off
	}
	duplicateHead := head
	for i := len(unique) - 1; i >= 0; i-- {
		off := unique[i]
		be.PutUint64(h[off:], head)
		head = base + off
		if uniqueTail == 0 {
			uniqueTail = head
		}
	}
	be.PutUint64(h[0x1a0:], head)
	be.PutUint64(h[0x1c0:], uniqueTail)
	generations := be.Uint32(h[0x1b4:])
	active := func(off uint64) uint64 { return base + end + off - first }
	for _, chain := range [][]uint64{unique, duplicate} {
		for i, off := range chain {
			original := h[off:end]
			block := live[off-first:]
			flags := be.Uint64(original[0x20:])
			if flags&0xff == 7 {
				flags |= 0x10
				be.PutUint64(original[0x20:], flags)
				be.PutUint64(original[0x38:], 0)
			}
			// A cataloged 0c90 already supplies the index. Its comparison
			// generation is bound without counting a newly built access path.
			if savedIndexes[be.Uint64(original[16:])] {
				flags &^= 0x2000
				be.PutUint64(original[0x20:], flags)
			}
			if flags&0x2000 != 0 {
				generations++
			}
			var previous, forward, permanentForward, comparisonFlags uint64
			// High bits carry the reference count and the shared-index flag.
			sharing := flags & 0xffffffff80000000
			switch uint32(flags) & 0x7fffffff {
			case 0x02002017, 0x02000017, 0x06002817:
				previous = head
				if i+1 < len(chain) {
					previous = active(chain[i+1])
				}
				if i > 0 {
					forward = active(chain[i-1])
				}
				comparisonFlags = sharing | 0x02005047 | flags&0x04000800
				if flags&0x2000 == 0 {
					comparisonFlags |= 0x10000000
				}
			case 0x2017, 0x17, 0x2817, 0x04000817, 0x04002817, 0x4417, 0x04004c17:
				previous, forward = duplicateHead, uniqueTail
				if i > 0 {
					previous = active(chain[i-1])
				}
				if i+1 < len(chain) {
					forward = active(chain[i+1])
				}
				permanentForward = forward
				comparisonFlags = sharing | 0x5447 | flags&0x04000800
				if flags&0x6000 == 0 {
					comparisonFlags |= 0x10000000
					permanentForward = active(chain[0])
					if i+1 < len(chain) {
						permanentForward = base + chain[i+1]
					}
				}
			default:
				return fmt.Errorf("ibmi save: unsupported rebuilt key flags %#x", flags)
			}
			be.PutUint64(original[0x30:], permanentForward)
			be.PutUint64(block, previous)
			be.PutUint64(block[0x20:], comparisonFlags)
			be.PutUint64(block[0x28:], active(off)+0x50)
			be.PutUint64(block[0x30:], forward)
			be.PutUint64(block[0x38:], 0x500000000000)
		}
	}
	clear(h[end:])
	copy(h[end:], live)
	be.PutUint64(h[0x160:], 0)
	be.PutUint32(h[0x1b4:], generations)
	be.PutUint64(h[0x1f0:], be.Uint64(h[0x1f0:])|0x8000008000000000)
	return nil
}

// restoreLinkedMemberStorage restores the 0b90 storage of a member
// with resident records, multiple access paths and an optional allocation page.
// The descriptor and all index segment placements are supplied by the caller.
func (o Object) restoreLinkedMemberStorage(bindings map[uint64]uint64, updated uint64, user bool, savedIndexes map[uint64]bool) ([]byte, storage.Reader, storage.Reader, error) {
	if (len(o.Sections) != 2 && len(o.Sections) != 3) || o.Sections[0].Data == nil || (o.Sections[0].LogicalSize != pageSize && o.Sections[0].LogicalSize != 2*pageSize) || o.Sections[0].Data.Size() != int64(o.Sections[0].LogicalSize) {
		return nil, nil, nil, fmt.Errorf("ibmi save: unsupported linked member layout")
	}
	seen := make(map[uint64]bool, len(bindings))
	for src, dst := range bindings {
		if src == 0 || dst == 0 || (src|dst)&segmentOffsetMask != 0 || seen[dst] {
			return nil, nil, nil, fmt.Errorf("ibmi save: overlapping or invalid linked member binding")
		}
		seen[dst] = true
	}
	s := o.Sections
	be := binary.BigEndian
	var header [0x402]byte
	if _, err := starfile.ReadFullAt(s[0].Data, header[:], 0); err != nil {
		return nil, nil, nil, err
	}
	p := MemberPlacement{Descriptor: bindings[be.Uint64(header[0xe0:])], Storage: bindings[s[0].Address], Data: bindings[s[1].Address]}
	owner := bindings[be.Uint64(header[0x58:])]
	if owner == 0 || p.Descriptor == 0 || p.Storage == 0 || p.Data == 0 {
		return nil, nil, nil, fmt.Errorf("ibmi save: missing linked member placement")
	}
	var aux storage.Reader
	var allocation uint64
	if len(s) == 3 {
		allocation = bindings[s[2].Address]
		if allocation == 0 {
			return nil, nil, nil, fmt.Errorf("ibmi save: missing linked allocation placement")
		}
		var err error
		aux, err = o.RestoreMemberSection(2, p.Storage)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	var width [4]byte
	if s[1].Data == nil {
		return nil, nil, nil, fmt.Errorf("ibmi save: missing member record section")
	}
	if _, err := starfile.ReadFullAt(s[1].Data, width[:], 24); err != nil {
		return nil, nil, nil, err
	}
	stride := be.Uint32(width[:])
	rows := be.Uint64(header[0x128:])
	if stride == 0 || rows != be.Uint64(header[0x130:]) || s[1].Data.Size() < 32 || rows > uint64(s[1].Data.Size()-32)/uint64(stride) {
		return nil, nil, nil, fmt.Errorf("ibmi save: inconsistent linked member record count")
	}
	h, data, err := o.placedRecordStorage(p, int(stride), int(be.Uint16(header[0x400:])), owner, updated, user)
	if err != nil {
		return nil, nil, nil, err
	}
	if check := be.Uint64(h[0x188:]); check != 0 {
		installed := bindings[check]
		if installed == 0 {
			return nil, nil, nil, fmt.Errorf("ibmi save: missing linked constraint control placement")
		}
		be.PutUint64(h[0x188:], installed)
	}
	if err := relocateMemberKeyChain(h, s[0].Address, p.Storage, bindings); err != nil {
		return nil, nil, nil, err
	}
	free := be.Uint64(h[0x1e0:]) - p.Storage
	// The save can contain superseded comparison blocks beyond the
	// permanent key area. Those blocks still name the source machine.
	savedCopies := free+0x50 <= uint64(len(h)) && be.Uint64(h[free+40:]) == s[0].Address+free+0x50
	if len(s) == 2 || savedCopies {
		if err := rebuildMemberKeys(h, p.Storage, savedIndexes); err != nil {
			return nil, nil, nil, err
		}
	}
	be.PutUint16(h[0xa6:], 1)
	be.PutUint16(h[0xf2:], 0)
	be.PutUint64(h[0x328:], rows)
	be.PutUint64(h[0x3c8:], allocation)
	return h, data, aux, nil
}

// File and member names are independent ten-byte components in a 0d50 name.
func (f DatabaseFile) logicalMemberName() ([]byte, error) {
	if len(f.RawName) != 30 || f.logicalAttributes == nil {
		return nil, fmt.Errorf("ibmi save: missing logical member name")
	}
	raw := bytes.Repeat([]byte{0x40}, 30)
	copy(raw, f.RawName[:10])
	_, err := starfile.ReadFullAt(f.logicalAttributes, raw[10:20], 4)
	return raw, err
}

// One logical member can draw records from several members of the same
// physical file. The format number selects a 128-byte binding in the file
// description. It can repeat across selectors and across logical members.
type logicalMemberSelector struct {
	name   string
	format int
}

type savedLogicalMember struct {
	name       string
	descriptor uint64
	attributes starfile.File
	selectors  []logicalMemberSelector
}

func (f DatabaseFile) logicalMembers(formats int) ([]savedLogicalMember, error) {
	if f.logicalAttributes == nil || formats < 1 || formats > 0xffff {
		return nil, nil
	}
	be := binary.BigEndian
	var members []savedLogicalMember
	for off, end := int64(0), f.logicalAttributes.Size(); off < end; {
		var head [130]byte
		if end-off < int64(len(head)) {
			return nil, nil
		}
		if _, err := starfile.ReadFullAt(f.logicalAttributes, head[:], off); err != nil {
			return nil, err
		}
		count := int(be.Uint16(head[128:]))
		size := int64(be.Uint32(head[:]))
		span := (size + 31) &^ 15
		name := textIdentifier(head[4:14])
		ptr := be.Uint64(head[120:])
		if count == 0 || be.Uint32(head[16:]) != 112 || int(be.Uint32(head[20:])) != 2+20*count ||
			size != int64(171+20*count) || span > end-off || name == "" || ptr <= segmentOffsetMask || ptr&segmentOffsetMask != 0xd10 {
			return nil, nil
		}
		rows := make([]byte, 20*count)
		if _, err := starfile.ReadFullAt(f.logicalAttributes, rows, off+130); err != nil {
			return nil, err
		}
		m := savedLogicalMember{name: name, descriptor: ptr &^ segmentOffsetMask,
			attributes: &starfile.Slice{Base: f.logicalAttributes, Offset: off, Length: span}}
		for i := range count {
			row := rows[20*i:]
			sel := logicalMemberSelector{textIdentifier(row[:10]), int(be.Uint16(row[10:]))}
			if sel.name == "" || sel.format < 1 || sel.format > formats {
				return nil, fmt.Errorf("ibmi save: invalid base member selector for %s", name)
			}
			m.selectors = append(m.selectors, sel)
		}
		members = append(members, m)
		off += span
	}
	return members, nil
}

// The single-member construction paths expect one base per format in
// format order. Multi-member selectors require their own storage placements.
func (f DatabaseFile) logicalMemberBaseNames(bindings int) ([]string, error) {
	members, err := f.logicalMembers(bindings)
	if err != nil || len(members) != 1 || len(members[0].selectors) != bindings {
		return nil, err
	}
	names := make([]string, bindings)
	for i, sel := range members[0].selectors {
		if sel.format != i+1 {
			return nil, fmt.Errorf("ibmi save: expected one base member per format")
		}
		names[i] = sel.name
	}
	return names, nil
}

// restoreMemberDirectories builds the file, record-format and member sharing
// directories of a physical file and its members. All referring logical files
// must have placements. Catalog order and repeated bindings both matter.
func (a *Archive) restoreMemberDirectories(library, name string, placement []uint64, logicals map[string][]uint64, owner, tod uint64) ([]databaseSegment, error) {
	if len(placement) < 4 {
		return nil, fmt.Errorf("ibmi save: expected file, file/format directories and one directory slot per physical member")
	}
	used := map[uint64]bool{0: true, owner: true}
	if owner == 0 || owner&segmentOffsetMask != 0 {
		return nil, fmt.Errorf("ibmi save: invalid sharing directory owner")
	}
	check := func(addrs ...uint64) error {
		for _, addr := range addrs {
			if used[addr] || addr&segmentOffsetMask != 0 {
				return fmt.Errorf("ibmi save: invalid or overlapping sharing directory placement")
			}
			used[addr] = true
		}
		return nil
	}
	for i, addr := range placement {
		if i >= 2 && addr == 0 {
			continue
		}
		if err := check(addr); err != nil {
			return nil, err
		}
	}
	for _, pair := range logicals {
		if len(pair) < 2 {
			return nil, fmt.Errorf("ibmi save: expected logical file and member placements")
		}
		addrs := pair
		if len(pair) == 2 && pair[1] == 0 {
			addrs = pair[:1]
		}
		if err := check(addrs...); err != nil {
			return nil, err
		}
	}
	files, err := a.DatabaseFiles()
	if err != nil {
		return nil, err
	}
	var base *DatabaseFile
	for i := range files {
		f := &files[i]
		if f.Library == library && f.Name == name {
			if base != nil {
				return nil, fmt.Errorf("ibmi save: ambiguous physical file %s/%s", library, name)
			}
			base = f
		}
	}
	if base == nil || len(base.Members) != len(placement)-3 || len(base.Formats) != 1 {
		return nil, nil
	}
	var fileUsers []uint64
	memberUsers := make(map[string][]uint64)
	formatUsers := []uint64{placement[0] + 0x1930}
	matched := make(map[string]bool)
	for _, f := range files {
		if f.Group != base.Group || f.Library != library || f.Description == nil || f.Description.Size() > 1<<20 {
			continue
		}
		d, err := starfile.ReadAll(f.Description)
		if err != nil {
			return nil, err
		}
		rows, _ := logicalBindings(d)
		if len(rows) == 0 {
			continue
		}
		var members []savedLogicalMember
		for i := 0; i < len(rows)/128; i++ {
			row := rows[i*128:]
			if textIdentifier(row[48:58]) != name || textIdentifier(row[58:68]) != library {
				continue
			}
			pair, ok := logicals[f.Name]
			if !ok {
				return nil, fmt.Errorf("ibmi save: missing logical placement for %s/%s", library, f.Name)
			}
			if pair[1] != 0 {
				if members == nil {
					members, err = f.logicalMembers(len(rows) / 128)
					if err != nil || len(members) != len(pair)-1 {
						return nil, err
					}
				}
				for m, logical := range members {
					for _, sel := range logical.selectors {
						if sel.format == i+1 {
							if !hasMemberNamed(*base, sel.name) {
								return nil, fmt.Errorf("ibmi save: unknown physical member %s", sel.name)
							}
							memberUsers[sel.name] = append(memberUsers[sel.name], pair[1+m]+0xd00)
						}
					}
				}
			} else if !f.standalone || binary.BigEndian.Uint64(d[0xe8:]) != 0 || binary.BigEndian.Uint64(d[0xf8:]) != 0 {
				return nil, nil
			}
			matched[f.Name] = true
			fileUsers = append(fileUsers, pair[0]+0x1900)
			if row[78] == 0xc2 && textIdentifier(row[68:78]) == base.Formats[0].Name {
				formatUsers = append(formatUsers, pair[0]+0x1900)
			}
		}
	}
	if len(matched) != len(logicals) || len(matched) == 0 || len(fileUsers) > 0xffff || len(formatUsers) > 0xffff {
		return nil, nil
	}
	if other, err := hasOtherLogicalDependent(files, *base, matched); err != nil || other {
		return nil, err
	}
	if placement[2] == 0 && len(formatUsers) > 1 {
		return nil, fmt.Errorf("ibmi save: missing directory placement for inherited formats")
	}
	parts := []databaseSegment{{placement[1], fileSharingDirectory(false, placement[1], owner, tod, fileUsers), pointerRows(len(fileUsers))}}
	if placement[2] != 0 {
		parts = append(parts, databaseSegment{placement[2], fileSharingDirectory(true, placement[2], owner, tod, formatUsers), pointerRows(len(formatUsers))})
	}
	for i, m := range base.Members {
		users := memberUsers[m.Name]
		addr := placement[3+i]
		if addr == 0 && len(users) == 0 {
			continue
		}
		if addr == 0 || len(users) > 0xffff {
			return nil, fmt.Errorf("ibmi save: invalid sharing directory for %s/%s", name, m.Name)
		}
		parts = append(parts, databaseSegment{addr, databaseSharingDirectory("MBR DATA-SHARING DIRECTORY", 3, addr, owner, tod, users), pointerRows(len(users))})
	}
	return parts, nil
}
