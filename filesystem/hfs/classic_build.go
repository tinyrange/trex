package hfs

import (
	"bytes"
	"fmt"
	"math"
	"sort"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
)

// ClassicBuildOptions describes a classic HFS volume. Names are Macintosh
// Roman bytes. BootBlocks, when supplied, are the original two boot sectors.
// BlessedPath uses the reversible paths returned by Open.
type ClassicBuildOptions struct {
	Size        int64
	Name        []byte
	BootBlocks  storage.Reader
	BlessedPath string
}

// ClassicBuildEntry preserves native catalog metadata and both forks. Path is
// the lookup key for parents and blessing; Name is the byte spelling on disk.
type ClassicBuildEntry = Entry

type classicAllocator struct {
	block, base int64
	used, total int64
	fragments   []hfsFragment
}

func (a *classicAllocator) allocate(source storage.Reader) (extent, error) {
	if source == nil || source.Size() == 0 {
		return extent{}, nil
	}
	size := source.Size()
	if size < 0 || size > (a.total-a.used)*a.block {
		return extent{}, fmt.Errorf("classic hfs: volume is full or fork size is invalid")
	}
	count := (size + a.block - 1) / a.block
	e := extent{uint16(a.used), uint16(count)}
	a.fragments = append(a.fragments, hfsFragment{a.base + a.used*a.block, source})
	a.used += count
	return e, nil
}

func validClassicName(name []byte, limit int) bool {
	return len(name) > 0 && len(name) <= limit && bytes.IndexByte(name, 0) < 0 && bytes.IndexByte(name, ':') < 0
}

func classicCatalogKey(parent uint32, name []byte) []byte {
	length := 6 + len(name)
	key := make([]byte, (length+2)&^1)
	key[0] = byte(length)
	be.PutUint32(key[2:], parent)
	key[6] = byte(len(name))
	copy(key[7:], name)
	return key
}

func putClassicExtent(dst []byte, e extent) {
	be.PutUint16(dst, e.start)
	be.PutUint16(dst[2:], e.count)
}

const classicNodeSize = 512

// BuildClassic builds a writable on-disk classic HFS layout from borrowed
// forks and metadata. It uses contiguous extents for the initial filesystem.
func BuildClassic(input []ClassicBuildEntry, options ClassicBuildOptions) (storage.Reader, error) {
	size := options.Size
	if size < 64<<10 || size%512 != 0 || size > math.MaxUint32 || !validClassicName(options.Name, 27) {
		return nil, fmt.Errorf("classic hfs: invalid volume size or name")
	}
	if options.BootBlocks != nil && options.BootBlocks.Size() != 1024 {
		return nil, fmt.Errorf("classic hfs: boot blocks must be 1024 bytes")
	}
	// Select the smallest allocation-block multiple that keeps all block
	// numbers representable, then leave room for the bitmap and alternate MDB.
	block := max(int64(1), (size/512+65534)/65535) * 512
	bitmapSectors := (size/block + 4095) / 4096
	base := (3 + bitmapSectors) * 512
	a := classicAllocator{block: block, base: base, total: (size - base - 1024) / block}
	records := make([]treeRecord, 0, len(input)*2+2)
	entries := make([]ClassicBuildEntry, 1, len(input)+1)
	entries[0] = ClassicBuildEntry{Path: "/", Kind: "directory"}
	ids := map[string]uint32{"/": 2}
	rootMetadata := false
	for _, e := range input {
		if e.Path == "/" && e.Kind == "directory" && !rootMetadata {
			entries[0] = e
			rootMetadata = true
			continue
		}
		if _, exists := ids[e.Path]; exists || (e.Kind != "file" && e.Kind != "directory") {
			return nil, fmt.Errorf("classic hfs: invalid or repeated entry %q", e.Path)
		}
		ids[e.Path] = 16 + uint32(len(entries)-1)
		entries = append(entries, e)
	}
	entries[0].Name = options.Name
	children := make(map[string]uint16)
	directories := map[string]bool{"/": true}
	for _, e := range entries[1:] {
		if e.Kind == "directory" {
			directories[e.Path] = true
		}
	}
	for _, e := range entries[1:] {
		parent, ok := classicParent(e.Path, e.Name)
		if !ok || !directories[parent] || !validClassicName(e.Name, 31) || children[parent] == math.MaxUint16 {
			return nil, fmt.Errorf("classic hfs: invalid name or parent for %q", e.Path)
		}
		children[parent]++
	}
	var files, folders uint32
	var rootFiles, rootDirs uint16
	for _, e := range entries {
		id, parent := ids[e.Path], uint32(1)
		if e.Path != "/" {
			p, _ := classicParent(e.Path, e.Name)
			parent = ids[p]
		}
		if len(e.FinderInfo) != 0 && len(e.FinderInfo) != 32 {
			return nil, fmt.Errorf("classic hfs: %q has invalid Finder info", e.Path)
		}
		var data []byte
		if e.Kind == "directory" {
			if e.Data != nil || e.Resource != nil {
				return nil, fmt.Errorf("classic hfs: directory %q has forks", e.Path)
			}
			data = make([]byte, 70)
			data[0] = 1
			be.PutUint16(data[2:], e.Flags)
			be.PutUint16(data[4:], children[e.Path])
			be.PutUint32(data[6:], id)
			putClassicDates(data[10:], e)
			copy(data[22:54], e.FinderInfo)
			thread := make([]byte, 46)
			thread[0] = 3
			be.PutUint32(thread[10:], parent)
			thread[14] = byte(len(e.Name))
			copy(thread[15:], e.Name)
			records = append(records, treeRecord{classicCatalogKey(id, nil), thread})
			if id != 2 {
				folders++
			}
			if parent == 2 {
				rootDirs++
			}
		} else {
			if e.Flags > math.MaxUint8 {
				return nil, fmt.Errorf("classic hfs: %q has invalid file flags", e.Path)
			}
			data = make([]byte, 102)
			data[0], data[2] = 2, byte(e.Flags)&^2 // file thread flag (no file threads)
			data[2] |= 0x80                        // used catalog record
			be.PutUint32(data[20:], id)
			putClassicDates(data[44:], e)
			if len(e.FinderInfo) != 0 {
				copy(data[4:20], e.FinderInfo[:16])
				copy(data[56:72], e.FinderInfo[16:])
			}
			for _, fork := range []struct {
				file           storage.Reader
				header, extent int
			}{{e.Data, 24, 74}, {e.Resource, 34, 86}} {
				ex, err := a.allocate(fork.file)
				if err != nil {
					return nil, fmt.Errorf("classic hfs: %q: %w", e.Path, err)
				}
				if fork.file != nil {
					be.PutUint16(data[fork.header:], ex.start)
					be.PutUint32(data[fork.header+2:], uint32(fork.file.Size()))
					be.PutUint32(data[fork.header+6:], uint32(int64(ex.count)*block))
					putClassicExtent(data[fork.extent:], ex)
				}
			}
			files++
			if parent == 2 {
				rootFiles++
			}
		}
		records = append(records, treeRecord{classicCatalogKey(parent, e.Name), data})
	}
	sort.Slice(records, func(i, j int) bool { return compareClassicKeys(records[i].key, records[j].key) < 0 })
	for i := 1; i < len(records); i++ {
		if compareClassicKeys(records[i-1].key, records[i].key) == 0 {
			return nil, fmt.Errorf("classic hfs: duplicate name under Macintosh collation")
		}
	}
	catalog, err := buildCatalogTree(records, 37, 0, classicNodeSize, 0)
	if err != nil {
		return nil, err
	}
	overflow, err := buildCatalogTree(nil, 7, 0, classicNodeSize, 0)
	if err != nil {
		return nil, err
	}
	overflowExtent, err := a.allocate(bytes.NewReader(overflow))
	if err != nil {
		return nil, err
	}
	catalogExtent, err := a.allocate(bytes.NewReader(catalog))
	if err != nil {
		return nil, err
	}
	mdb := make([]byte, 512)
	be.PutUint16(mdb, 0x4244)
	be.PutUint32(mdb[2:], entries[0].Created)
	be.PutUint32(mdb[6:], entries[0].Modified)
	be.PutUint16(mdb[10:], 1<<8)
	be.PutUint16(mdb[12:], rootFiles)
	be.PutUint16(mdb[14:], 3)
	if a.used < a.total {
		be.PutUint16(mdb[16:], uint16(a.used))
	}
	be.PutUint16(mdb[18:], uint16(a.total))
	be.PutUint32(mdb[20:], uint32(block))
	be.PutUint32(mdb[24:], uint32(block*4))
	be.PutUint16(mdb[28:], uint16(base/512))
	be.PutUint32(mdb[30:], uint32(len(entries)-1)+16)
	be.PutUint16(mdb[34:], uint16(a.total-a.used))
	mdb[36] = byte(len(options.Name))
	copy(mdb[37:], options.Name)
	be.PutUint32(mdb[64:], entries[0].Backup)
	be.PutUint32(mdb[70:], 1)
	be.PutUint32(mdb[74:], uint32(len(overflow)))
	be.PutUint32(mdb[78:], uint32(len(catalog)))
	be.PutUint16(mdb[82:], rootDirs)
	be.PutUint32(mdb[84:], files)
	be.PutUint32(mdb[88:], folders)
	if options.BlessedPath != "" {
		if !directories[options.BlessedPath] {
			return nil, fmt.Errorf("classic hfs: blessed folder %q does not exist", options.BlessedPath)
		}
		be.PutUint32(mdb[92:], ids[options.BlessedPath])
	}
	be.PutUint32(mdb[130:], uint32(len(overflow)))
	putClassicExtent(mdb[134:], overflowExtent)
	be.PutUint32(mdb[146:], uint32(len(catalog)))
	putClassicExtent(mdb[150:], catalogExtent)

	bitmap := make([]byte, bitmapSectors*512)
	for i := int64(0); i < a.used; i++ {
		bitmap[i/8] |= 0x80 >> (i % 8)
	}
	a.fragments = append(a.fragments, hfsFragment{1024, bytes.NewReader(mdb)},
		hfsFragment{1536, bytes.NewReader(bitmap)}, hfsFragment{size - 1024, bytes.NewReader(mdb)})
	if options.BootBlocks != nil {
		a.fragments = append(a.fragments, hfsFragment{0, options.BootBlocks})
	}
	return composeClassicVolume(size, a.fragments)
}

func classicParent(path string, name []byte) (string, bool) {
	var parent string
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			parent = path[:i]
			if i == 0 {
				parent = "/"
			}
			return parent, path[i+1:] == component(name)
		}
	}
	return "", false
}

func putClassicDates(dst []byte, e Entry) {
	be.PutUint32(dst, e.Created)
	be.PutUint32(dst[4:], e.Modified)
	be.PutUint32(dst[8:], e.Backup)
}

func composeClassicVolume(size int64, fragments []hfsFragment) (storage.Reader, error) {
	sort.Slice(fragments, func(i, j int) bool { return fragments[i].offset < fragments[j].offset })
	var ranges []storage.Range
	var offset int64
	for _, f := range fragments {
		ranges = append(ranges, storage.Range{Source: unixfs.Zero(f.offset - offset), Length: f.offset - offset},
			storage.Range{Source: f.source, Length: f.source.Size()})
		offset = f.offset + f.source.Size()
	}
	ranges = append(ranges, storage.Range{Source: unixfs.Zero(size - offset), Length: size - offset})
	return storage.Compose(ranges...)
}

// Order of single bytes under the classic HFS Roman catalog comparison.
// Equal ranks are equivalent in filenames, including space and no-break space.
var romanCatalogOrder = [256]byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x22, 0x23, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
	0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
	0x47, 0x48, 0x57, 0x59, 0x5d, 0x5f, 0x66, 0x68, 0x6a, 0x6c, 0x72, 0x74, 0x76, 0x78, 0x7a, 0x7e,
	0x8c, 0x8e, 0x90, 0x92, 0x95, 0x97, 0x9e, 0xa0, 0xa2, 0xa4, 0xa7, 0xa9, 0xaa, 0xab, 0xac, 0xad,
	0x4e, 0x48, 0x57, 0x59, 0x5d, 0x5f, 0x66, 0x68, 0x6a, 0x6c, 0x72, 0x74, 0x76, 0x78, 0x7a, 0x7e,
	0x8c, 0x8e, 0x90, 0x92, 0x95, 0x97, 0x9e, 0xa0, 0xa2, 0xa4, 0xa7, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3,
	0x4a, 0x4c, 0x5a, 0x60, 0x7b, 0x7f, 0x98, 0x4f, 0x49, 0x51, 0x4a, 0x4b, 0x4c, 0x5a, 0x60, 0x63,
	0x64, 0x65, 0x6e, 0x6f, 0x70, 0x71, 0x7b, 0x84, 0x85, 0x86, 0x7f, 0x80, 0x9a, 0x9b, 0x9c, 0x98,
	0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0x94, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0x4d, 0x81,
	0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0x55, 0x8a, 0xcc, 0x4d, 0x81,
	0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0x26, 0x27, 0xd4, 0x20, 0x49, 0x4b, 0x80, 0x82, 0x82,
	0xd5, 0xd6, 0x24, 0x25, 0x2d, 0x2e, 0xd7, 0xd8, 0xa6, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
	0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
}

func compareClassicKeys(a, b []byte) int {
	if order := bytes.Compare(a[2:6], b[2:6]); order != 0 {
		return order
	}
	a, b = a[7:7+int(a[6])], b[7:7+int(b[6])]
	for i := range min(len(a), len(b)) {
		if order := int(romanCatalogOrder[a[i]]) - int(romanCatalogOrder[b[i]]); order != 0 {
			return order
		}
	}
	return len(a) - len(b)
}
