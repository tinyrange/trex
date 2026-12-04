package apfs

import (
	"fmt"
	"sort"
	"strings"
)

// Lazy access reads only the filesystem-tree nodes that can hold the wanted
// records, so single paths stay cheap on volumes too large for Entries.

const rootDirectory = 2

// DirectoryEntry is one name in a directory, without its inode.
type DirectoryEntry struct {
	Name, Path, Kind string
	ID               uint64
}

// scan visits the records with the given object ID and record type in key order.
func (v *Volume) scan(id, kind uint64, visit func(k, b []byte) error) error {
	t, err := v.filesystemTree()
	if err != nil {
		return err
	}
	// Compare a key's (object ID, type) prefix with the target.
	compare := func(k []byte) int {
		header := le.Uint64(k)
		kid, kkind := header&0x0fffffffffffffff, header>>60
		switch {
		case kid != id:
			if kid < id {
				return -1
			}
			return 1
		case kkind != kind:
			if kkind < kind {
				return -1
			}
			return 1
		}
		return 0
	}
	skip := func(key, next []byte) bool {
		if len(key) < 8 || compare(key) > 0 {
			return true
		}
		return next != nil && len(next) >= 8 && compare(next) < 0
	}
	err = v.container.walkTreeRead(v.block, t.root, t.resolve, t.hashType, t.sealHash, func(k, b []byte) error {
		if len(k) < 8 {
			return fmt.Errorf("apfs: truncated filesystem key")
		}
		// Pruning bounds the leaves read; filter records within them.
		if compare(k) == 0 {
			return visit(k, b)
		}
		return nil
	}, nil, skip)
	return err
}

// directory lists a directory inode's records, sorted by name.
func (v *Volume) directory(id uint64) ([]directoryEntry, error) {
	r := newFSRecords()
	if err := v.scan(id, 9, func(k, b []byte) error { return r.add(v, k, b) }); err != nil {
		return nil, err
	}
	children := r.directories[id]
	sort.Slice(children, func(i, j int) bool { return children[i].name < children[j].name })
	return children, nil
}

// resolvePath follows directory records from the root without following
// symbolic links. Absent paths return 0.
func (v *Volume) resolvePath(path string) (uint64, string, error) {
	id, clean := uint64(rootDirectory), "/"
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return 0, "", fmt.Errorf("apfs: path %q contains ..", path)
		}
		children, err := v.directory(id)
		if err != nil {
			return 0, "", err
		}
		i := sort.Search(len(children), func(i int) bool { return children[i].name >= part })
		if i == len(children) || children[i].name != part {
			return 0, "", nil
		}
		id, clean = children[i].id, strings.TrimSuffix(clean, "/")+"/"+part
	}
	return id, clean, nil
}

func directoryKind(kind uint16) string {
	switch kind {
	case 4:
		return "directory"
	case 8:
		return "file"
	case 10:
		return "symlink"
	}
	return "special"
}

// List returns the names in the directory at path, or nil when it is absent.
func (v *Volume) List(path string) ([]DirectoryEntry, error) {
	id, clean, err := v.resolvePath(path)
	if err != nil || id == 0 {
		return nil, err
	}
	children, err := v.directory(id)
	if err != nil {
		return nil, err
	}
	result := make([]DirectoryEntry, 0, len(children))
	for _, c := range children {
		result = append(result, DirectoryEntry{Name: c.name, Path: strings.TrimSuffix(clean, "/") + "/" + c.name, Kind: directoryKind(c.kind), ID: c.id})
	}
	return result, nil
}

// Lookup returns the entry at path with its data, or nil when it is absent.
// Sealed volumes keep extents in a separate tree; use Entries for those.
func (v *Volume) Lookup(path string, raw bool) (*Entry, error) {
	if v.ExtentTree != 0 {
		return nil, fmt.Errorf("apfs: lazy lookup does not support sealed extent trees")
	}
	id, clean, err := v.resolvePath(path)
	if err != nil || id == 0 {
		return nil, err
	}
	r := newFSRecords()
	add := func(k, b []byte) error { return r.add(v, k, b) }
	if err := v.scan(id, 3, add); err != nil {
		return nil, err
	}
	n := r.inodes[id]
	if n == nil {
		return nil, fmt.Errorf("apfs: directory references missing inode %d", id)
	}
	if err := v.scan(id, 4, add); err != nil {
		return nil, err
	}
	if n.entry.Kind == "file" {
		if err := v.scan(n.entry.PrivateID, 8, add); err != nil {
			return nil, err
		}
	}
	for _, a := range r.attributes {
		if a.stream != 0 {
			if err := v.scan(a.stream, 8, add); err != nil {
				return nil, err
			}
		}
	}
	if err := v.finish(r, raw); err != nil {
		return nil, err
	}
	e := r.inodes[id].entry
	e.Path = clean
	return &e, nil
}
