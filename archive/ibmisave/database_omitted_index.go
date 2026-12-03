package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	starfile "github.com/tinyrange/trex/storage/star"
)

// The last two bytes of an RS540 access-path level identifier are the
// low halfword of the saved segment ID. Resolve it within the physical
// member's key chain, where multiple formats can name the same path.
func memberLevelIndexes(h []byte, base uint64, level []byte) (map[uint64]uint32, error) {
	return memberKeyIndexes(h, base, func(saved uint64, _ []byte) bool {
		return uint16(saved>>24) == binary.BigEndian.Uint16(level[11:])
	})
}

func memberKeyIndexes(h []byte, base uint64, matches func(uint64, []byte) bool) (map[uint64]uint32, error) {
	be := binary.BigEndian
	extent := be.Uint64(h[0x118:]) - base
	end := be.Uint64(h[0x1e0:]) - base
	if end > uint64(len(h)) || extent > end || end-extent < 32 {
		return nil, fmt.Errorf("ibmi save: invalid saved member key extent")
	}
	found := make(map[uint64]uint32)
	for at := extent + 32; at < end; {
		if end-at < 80 {
			return nil, fmt.Errorf("ibmi save: short saved member key description")
		}
		size := be.Uint64(h[at+8:])
		saved := be.Uint64(h[at+16:])
		if size <= 80 || size%8 != 0 || size > end-at || saved == 0 || saved&segmentOffsetMask != 0 {
			return nil, fmt.Errorf("ibmi save: invalid saved key block at %#x", at)
		}
		if matches(saved, h[at:at+size]) {
			size := be.Uint32(h[at+56:])
			if prev, ok := found[saved]; ok && prev != size {
				return nil, fmt.Errorf("ibmi save: inconsistent saved index size")
			}
			found[saved] = size
		}
		at += size
	}
	return found, nil
}

type memberIndexDefinition struct {
	saved      uint64
	size       uint32
	level      [13]byte
	attributes starfile.File
	stores     []*Object
}

// A rebuilt access path on the RS540 distribution can retain its original DDS
// level even though its saved SID changed. The owning member was allocated
// immediately after the index and its associated space. Sharing members carry
// the owner's full level identifier. Only consider addresses actually named
// in the participating record store's saved key chain.
func rebuiltIndexOwners(f DatabaseFile, files []DatabaseFile, level [13]byte, store *Object) (map[uint64]bool, error) {
	be := binary.BigEndian
	owners := make(map[uint64]bool)
	for _, peer := range files {
		if peer.Library != f.Library || peer.Group != f.Group {
			continue
		}
		var descriptor uint64
		var at int64
		var attrs starfile.File
		if len(peer.Members) == 1 && peer.Members[0].storage == store {
			m := peer.Members[0]
			descriptor, at, attrs = m.Descriptor, 194, m.Attributes
		} else if peer.logicalAttributes != nil && len(store.RawName) == 30 {
			// The owner of a rebuilt single-format index refers to this base member.
			attrs = peer.logicalAttributes
			var head [150]byte
			if attrs.Size() < int64(len(head)) {
				continue
			}
			if _, err := starfile.ReadFullAt(attrs, head[:], 0); err != nil {
				return nil, err
			}
			if be.Uint16(head[128:]) != 1 || !bytes.Equal(head[130:140], store.RawName[10:20]) {
				continue
			}
			trailer := int64(be.Uint32(head[:])) + 15
			if trailer >= attrs.Size() {
				continue
			}
			var sharing [1]byte
			if _, err := starfile.ReadFullAt(attrs, sharing[:], trailer); err != nil {
				return nil, err
			}
			if sharing[0]&0x80 != 0 {
				continue
			}
			descriptor, at = be.Uint64(head[120:])&^segmentOffsetMask, 183
		} else {
			continue
		}
		if attrs == nil || at+13 > attrs.Size() || descriptor == 0 {
			continue
		}
		var key [13]byte
		if _, err := starfile.ReadFullAt(attrs, key[:], at); err != nil {
			return nil, err
		}
		if key != level {
			continue
		}
		if peer.logicalAttributes != nil {
			if peer.Description == nil || peer.Description.Size() > 1<<20 {
				continue
			}
			d, err := starfile.ReadAll(peer.Description)
			if err != nil {
				return nil, err
			}
			rows, _ := logicalBindings(d)
			if len(rows) != 128 || !bytes.Equal(rows[48:58], store.RawName[:10]) || textIdentifier(rows[58:68]) != f.Library {
				continue
			}
		}
		if len(peer.Members) == 1 && peer.Members[0].index != nil && len(peer.Members[0].index.Sections) != 0 {
			owners[peer.Members[0].index.Sections[0].Address] = true
			continue
		}
		sid := descriptor >> 24
		for n := 0; n < 2; {
			sid = (sid - 0x278de4d24b) & ((1 << 38) - 1)
			if sid >= 1<<24 && sid&15 != 0 && sid&0xffff00 != 0 {
				n++
			}
		}
		owners[sid<<24] = true
	}
	return owners, nil
}

// Match the level against every participating base member. A shared
// access path can have a different name from its second logical file.
// selectIndexMember narrows member-specific metadata while preserving the
// file schema, so two members of a physical file keep distinct access paths.
func (f DatabaseFile) selectIndexMember(name string) (DatabaseFile, error) {
	if name == "" {
		return f, nil
	}
	for _, m := range f.Members {
		if m.Name == name {
			f.Members = []DatabaseMember{m}
			return f, nil
		}
	}
	if f.Description != nil && f.Description.Size() >= 8 && f.logicalAttributes != nil {
		var count [2]byte
		if _, err := starfile.ReadFullAt(f.Description, count[:], 6); err != nil {
			return DatabaseFile{}, err
		}
		members, err := f.logicalMembers(int(binary.BigEndian.Uint16(count[:])))
		if err != nil {
			return DatabaseFile{}, err
		}
		for _, m := range members {
			if m.name == name {
				f.logicalAttributes = m.attributes
				return f, nil
			}
		}
	}
	return DatabaseFile{}, fmt.Errorf("ibmi save: unknown member %s of %s/%s", name, f.Library, f.Name)
}
