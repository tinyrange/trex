package wim

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"

	"github.com/tinyrange/trex/compression/lzms"
	"github.com/tinyrange/trex/compression/lzx"
	"github.com/tinyrange/trex/compression/xpress"
	virtualfs "github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/storage"
	bytecache "github.com/tinyrange/trex/storage/cache"
	starfile "github.com/tinyrange/trex/storage/star"

	"go.starlark.net/starlark"
)

const (
	wimHeaderSize           = 208
	wimResourceMetadata     = 0x02
	wimResourceCompressed   = 0x04
	wimResourceSolid        = 0x10
	wimLookupEntrySize      = 50
	wimMetadataEntryBaseLen = 102
	wimSolidResourceMagic   = int64(0x100000000)
	wimFlagXPRESS           = 0x00020000
	wimFlagLZX              = 0x00040000
	wimFlagLZMS             = 0x00080000
	// Eager reads are metadata, not file payloads. Payloads use ResourceFile's
	// bounded chunk reads even when the complete file is larger than this limit.
	wimMaximumMetadataBytes = int64(1 << 30)
)

func Builtin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	referenceValue := starlark.Value(starlark.None)
	cacheBytes := int64(bytecache.DefaultBytes)
	var cacheIdentity string
	if err := starlark.UnpackArgs("wim", args, kwargs, "file", &value, "references?", &referenceValue, "cache_bytes?", &cacheBytes, "verified_cache_identity?", &cacheIdentity); err != nil {
		return nil, err
	}
	file, ok := value.(starfile.File)
	if !ok {
		return nil, fmt.Errorf("wim: got %s, want file", value.Type())
	}
	var references []storage.Reader
	if referenceValue != starlark.None {
		iterable, ok := referenceValue.(starlark.Iterable)
		if !ok {
			return nil, fmt.Errorf("wim: references got %s, want iterable", referenceValue.Type())
		}
		iterator := iterable.Iterate()
		defer iterator.Done()
		var item starlark.Value
		for iterator.Next(&item) {
			reference, ok := item.(starfile.File)
			if !ok {
				return nil, fmt.Errorf("wim: references[%d] got %s, want file", len(references), item.Type())
			}
			references = append(references, reference)
		}
	}
	if cacheIdentity == "" {
		return OpenWithReferencesCache(file, references, cacheBytes)
	}
	if len(references) != 0 {
		return nil, fmt.Errorf("wim: a cache identity requires a single verified archive source")
	}
	derived, err := verifiedDerivedChunks(thread, cacheIdentity)
	if err != nil {
		return nil, err
	}
	return openWithReferencesDerived(file, references, cacheBytes, derived)
}

type Archive struct {
	// directoryMu protects lazy directory and path indexes during concurrent reads.
	directoryMu      sync.Mutex
	linkMu           sync.Mutex
	legacyIDs        map[uint32][20]byte
	file             storage.Reader
	flags            uint32
	chunkSize        int
	partNumber       uint16
	totalParts       uint16
	imageCount       int
	lookup           []wimLookupEntry
	byHash           map[[20]byte]indexedResourceLocation
	lastResource     *wimResourceBacking
	resourceBackings []*wimResourceBacking
	backingSlab      []wimResourceBacking
	backingNext      int
	locationsByHash  map[string][]wimResourceLocation // Only hashes with multiple locations.
	xml              wimResource
	boot             wimResource
	images           []image
	cacheStore       *bytecache.Cache
	blobCache        *bytecache.Cache
	blobHotCache     *bytecache.Cache
	missMu           sync.Mutex
	recentMisses     [64]string
	missCount        uint64
	cacheSource      uint64
	derivedChunks    *derivedChunkCache
}

type image struct {
	linkAliases     map[wimLink]uint64
	index           int
	resource        wimResource
	metadata        []byte // Legacy metadata and explicitly constructed images.
	metadataDigest  [32]byte
	compactMetadata bool
	security        [][]byte
	root            entry
	dirs            map[string][]entry
	// Path lookup points into immutable, fully sorted directory slices rather
	// than allocating another complete entry for each path.
	byPath map[string]*entry
}

type wimResource struct {
	size         int64
	flags        byte
	offset       int64
	originalSize int64
	chunkSize    int
	compression  uint32
}

type wimResourceLocation struct {
	archive    *Archive
	external   storage.Reader
	resource   wimResource
	blobOffset int64
	blobSize   int64
	lookupPart uint16
	refCount   uint32
}

type wimLookupEntry struct {
	resource wimResource
	part     uint16
	refCount uint32
	hash     [20]byte
}

type wimTaggedItem struct {
	tag  uint32
	data []byte
}

type entry struct {
	taggedItems        []wimTaggedItem
	extendedAttributes []virtualfs.ExtendedAttribute
	namedStreams       map[string]starfile.File
	name               string
	path               string
	shortName          string
	size               int64
	attrs              uint32
	securityID         uint32
	creationTime       uint64
	lastAccessTime     uint64
	lastWriteTime      uint64
	reparseTag         uint32
	hardLink           uint64
	streamCount        uint16
	hash               [20]byte
	isDir              bool
	subdirOff          uint64
}

// EntryInfo describes one image path without exposing WIM metadata internals.
type EntryInfo struct {
	Name           string
	Path           string
	Size           int64
	Directory      bool
	Attributes     uint32
	HardLinkID     uint64
	SHA1           [20]byte
	CreationTime   uint64
	LastAccessTime uint64
	LastWriteTime  uint64
}

// FileReadOrder identifies the physical resource and logical blob position
// used to read a file. It is intended only for locality-preserving ordering;
// callers must not interpret it as a persistent file identity.
type FileReadOrder struct {
	Source         uint64
	ResourceOffset int64
	BlobOffset     int64
}

// ReadOrder returns a locality key for one image file without reading its
// content.
func (w *Archive) ReadOrder(name string) (FileReadOrder, error) {
	entry, err := w.lookupPath(name)
	if err != nil {
		return FileReadOrder{}, err
	}
	if entry.isDir {
		return FileReadOrder{}, fmt.Errorf("wim: path %q is a directory", name)
	}
	location, ok := w.lookupResource(entry.hash)
	if !ok || location.external != nil || location.archive == nil {
		return FileReadOrder{}, fmt.Errorf("wim: path %q has no ordered WIM resource", name)
	}
	return FileReadOrder{Source: location.archive.cacheSource, ResourceOffset: location.resource.offset, BlobOffset: location.blobOffset}, nil
}

// NamedFile is a synthetic metadata file exposed by a WIM container.
type NamedFile struct {
	Name string
	File starfile.File
}

// ExternalResource is content from a non-WIM package, addressed by the same
// SHA-1 stored in WIM image metadata. UUP canonical cabinets use this form for
// files which participate in a composed image without being stored in a
// reference ESD.
type ExternalResource struct {
	SHA1 [20]byte
	File storage.Reader
}

func Open(file storage.Reader) (*Archive, error) {
	return OpenWithCache(file, bytecache.New(bytecache.DefaultBytes), 1)
}

// OpenWithReferences opens a metadata WIM/ESD and adds resource-only WIM/ESD
// containers to its content-addressed resource lookup. The inputs remain
// random-access readers and are never extracted or joined into a host file.
func OpenWithReferences(file storage.Reader, references []storage.Reader) (*Archive, error) {
	return OpenWithReferencesCache(file, references, bytecache.DefaultBytes)
}

// OpenWithReferencesCache opens a referenced WIM set with an explicit bounded
// in-memory decompressed-chunk cache. The cache is never persisted.
func OpenWithReferencesCache(file storage.Reader, references []storage.Reader, maximumCacheBytes int64) (*Archive, error) {
	return openWithReferencesDerived(file, references, maximumCacheBytes, nil)
}

func openWithReferencesDerived(file storage.Reader, references []storage.Reader, maximumCacheBytes int64, derived *derivedChunkCache) (*Archive, error) {
	if maximumCacheBytes < 0 {
		return nil, fmt.Errorf("wim: negative cache bound %d", maximumCacheBytes)
	}
	store := bytecache.New(maximumCacheBytes)
	archive, err := openWithCache(file, store, 1, true, derived)
	if err != nil {
		return nil, err
	}
	if err := archive.addReferenceIndexes(store, references); err != nil {
		return nil, err
	}
	archive.configureSolidBlobCache(maximumCacheBytes)
	return archive, nil
}

// OpenResourceIndexWithReferences opens only the content-addressed resource
// indexes. It intentionally does not decode image metadata or payloads, making
// it suitable for format inspection and reference-set validation.
func OpenResourceIndexWithReferences(file storage.Reader, references []storage.Reader) (*Archive, error) {
	store := bytecache.New(bytecache.DefaultBytes)
	archive, err := openWithCache(file, store, 1, false, nil)
	if err != nil {
		return nil, err
	}
	if err := archive.addReferenceIndexes(store, references); err != nil {
		return nil, err
	}
	return archive, nil
}

func (w *Archive) addReferenceIndexes(store *bytecache.Cache, references []storage.Reader) error {
	type result struct {
		archive *Archive
		err     error
	}
	results := make([]result, len(references))
	workers := min(len(references), 4)
	jobs := make(chan int, len(references))
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			for index := range jobs {
				reference, err := openWithCache(references[index], store, uint64(index+2), false, nil)
				results[index] = result{archive: reference, err: err}
			}
		}()
	}
	for index := range references {
		jobs <- index
	}
	close(jobs)
	group.Wait()
	for index, result := range results {
		if result.err != nil {
			return fmt.Errorf("wim: reference %d: %w", index, result.err)
		}
		reference := result.archive
		// Remap backing ordinals once, independently of randomized hash iteration.
		base := uint64(len(w.resourceBackings))
		if base+uint64(len(reference.resourceBackings)) > 1<<32 {
			return fmt.Errorf("wim: too many resource backings")
		}
		w.resourceBackings = append(w.resourceBackings, reference.resourceBackings...)
		for hash, compact := range reference.byHash {
			if history := reference.locationsByHash[string(hash[:])]; len(history) == 0 {
				if compact.blobSize() != 0 {
					compact = compact.remapBacking(uint32(base))
					w.addIndexedLocation(hash, compact)
				}
				continue
			}
			for _, location := range reference.resourceLocations(string(hash[:])) {
				if location.blobSize == 0 {
					continue
				}
				w.addResourceLocation(string(hash[:]), location)
			}
		}
		// Locations retain only the reference's reading context. Its private
		// lookup indexes have been imported; retaining them duplicates every
		// hash entry for the rest of the image lifetime.
		reference.byHash = nil
		reference.resourceBackings = nil
		reference.lastResource = nil
		reference.locationsByHash = nil
	}
	return nil
}

// MissingResourceHashes returns the distinct nonzero metadata hashes which
// are not currently backed by the metadata WIM or any reference WIM.
func (w *Archive) MissingResourceHashes() ([][20]byte, error) {
	missing := make(map[[20]byte]struct{})
	for imageIndex := range w.images {
		image := &w.images[imageIndex]
		pending := []entry{image.root}
		for len(pending) > 0 {
			current := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			children, err := w.readWIMDir(image, current)
			if err != nil {
				return nil, err
			}
			for _, child := range children {
				if child.isDir {
					pending = append(pending, child)
					continue
				}
				if child.hash == ([20]byte{}) {
					continue
				}
				if _, found := w.lookupResource(child.hash); !found {
					missing[child.hash] = struct{}{}
				}
			}
		}
	}
	result := make([][20]byte, 0, len(missing))
	for digest := range missing {
		result = append(result, digest)
	}
	sort.Slice(result, func(i, j int) bool {
		return bytes.Compare(result[i][:], result[j][:]) < 0
	})
	return result, nil
}

// AddExternalResources adds content-addressed files from canonical package
// containers and refreshes any metadata entries already visited by an
// inspection pass.
func (w *Archive) AddExternalResources(resources []ExternalResource) error {
	for index, resource := range resources {
		if resource.File == nil || resource.File.Size() < 0 {
			return fmt.Errorf("wim: external resource %d has no valid file", index)
		}
		location := wimResourceLocation{external: resource.File, blobSize: resource.File.Size()}
		key := string(resource.SHA1[:])
		w.addResourceLocation(key, location)
	}
	for imageIndex := range w.images {
		image := &w.images[imageIndex]
		for directory, entries := range image.dirs {
			for index := range entries {
				if location, found := w.lookupResource(entries[index].hash); found {
					entries[index].size = location.blobSize
				}
			}
			image.dirs[directory] = entries
		}
		for name, entry := range image.byPath {
			if location, found := w.lookupResource(entry.hash); found {
				entry.size = location.blobSize
				image.byPath[name] = entry
			}
		}
	}
	return nil
}

func OpenWithCache(file storage.Reader, store *bytecache.Cache, source uint64) (*Archive, error) {
	return openWithCache(file, store, source, true, nil)
}

func openWithCache(file storage.Reader, store *bytecache.Cache, source uint64, readImages bool, derived *derivedChunkCache) (*Archive, error) {
	if file == nil {
		return nil, fmt.Errorf("wim: nil source")
	}
	header := make([]byte, wimHeaderSize)
	if err := readWIMFullAt(file, header, 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(header[0:8], []byte{'M', 'S', 'W', 'I', 'M', 0, 0, 0}) {
		return nil, fmt.Errorf("wim: invalid MSWIM signature")
	}
	headerSize := binary.LittleEndian.Uint32(header[8:12])
	if headerSize == 96 && binary.LittleEndian.Uint32(header[12:16]) == 0x010a00 {
		return openLegacyWIM(file, header[:96], store, source, readImages)
	}
	if headerSize < wimHeaderSize {
		return nil, fmt.Errorf("wim: unsupported header size %d", headerSize)
	}
	if derived == nil {
		derived = derivedWIMMember(file)
	}
	w := &Archive{
		file:            file,
		flags:           binary.LittleEndian.Uint32(header[16:20]),
		chunkSize:       int(binary.LittleEndian.Uint32(header[20:24])),
		partNumber:      binary.LittleEndian.Uint16(header[40:42]),
		totalParts:      binary.LittleEndian.Uint16(header[42:44]),
		imageCount:      int(binary.LittleEndian.Uint32(header[44:48])),
		byHash:          make(map[[20]byte]indexedResourceLocation),
		locationsByHash: make(map[string][]wimResourceLocation),
		xml:             parseWIMResource(header[72:96]),
		boot:            parseWIMResource(header[96:120]),
		cacheStore:      store, cacheSource: source,
		derivedChunks: derived,
	}
	// Construction-only input table: runtime lookup uses byHash/history and
	// decoded images. No lazy reader needs this second full resource inventory.
	defer func() { w.lookup = nil }()
	compressionFlags := w.flags & (wimFlagXPRESS | wimFlagLZX | wimFlagLZMS)
	if w.chunkSize == 0 {
		if compressionFlags != 0 {
			return nil, fmt.Errorf("wim: compressed archive has zero chunk size")
		}
	} else if w.chunkSize&(w.chunkSize-1) != 0 {
		return nil, fmt.Errorf("wim: invalid chunk size %d", w.chunkSize)
	}
	lookupResource := parseWIMResource(header[48:72])
	lookupData, err := w.readResource(lookupResource)
	if err != nil {
		return nil, fmt.Errorf("lookup table: %w", err)
	}
	if len(lookupData)%wimLookupEntrySize != 0 {
		return nil, fmt.Errorf("wim: invalid lookup table size")
	}
	w.lookup = make([]wimLookupEntry, 0, len(lookupData)/wimLookupEntrySize)
	for off := 0; off+wimLookupEntrySize <= len(lookupData); off += wimLookupEntrySize {
		entry := wimLookupEntry{
			resource: parseWIMResource(lookupData[off : off+24]),
			part:     binary.LittleEndian.Uint16(lookupData[off+24 : off+26]),
			refCount: binary.LittleEndian.Uint32(lookupData[off+26 : off+30]),
		}
		copy(entry.hash[:], lookupData[off+30:off+50])
		w.lookup = append(w.lookup, entry)
	}
	if err := w.indexLookupResources(); err != nil {
		return nil, err
	}
	if readImages {
		if err := w.readImages(); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (w *Archive) indexLookupResources() error {
	for index := 0; index < len(w.lookup); {
		if w.lookup[index].resource.flags&wimResourceSolid == 0 {
			entry := w.lookup[index]
			w.addResourceLocation(string(entry.hash[:]), wimResourceLocation{
				archive: w, resource: entry.resource, blobSize: entry.resource.originalSize,
				lookupPart: entry.part, refCount: entry.refCount,
			})
			index++
			continue
		}
		end := index + 1
		for end < len(w.lookup) && w.lookup[end].resource.flags&wimResourceSolid != 0 {
			end++
		}
		if err := w.indexSolidRun(w.lookup[index:end]); err != nil {
			return err
		}
		index = end
	}
	return nil
}

func (w *Archive) indexSolidRun(entries []wimLookupEntry) error {
	type solidResource struct {
		base     int64
		resource wimResource
	}
	var resources []solidResource
	var logicalSize int64
	for _, entry := range entries {
		if entry.resource.originalSize != wimSolidResourceMagic {
			continue
		}
		resource, err := w.loadSolidResource(entry.resource)
		if err != nil {
			return fmt.Errorf("wim: solid resource at %#x: %w", entry.resource.offset, err)
		}
		resources = append(resources, solidResource{base: logicalSize, resource: resource})
		logicalSize += resource.originalSize
	}
	if len(resources) == 0 {
		return fmt.Errorf("wim: solid lookup run has no resource descriptor")
	}
	for _, entry := range entries {
		if entry.resource.originalSize == wimSolidResourceMagic {
			continue
		}
		blobOffset := entry.resource.offset
		blobSize := entry.resource.size
		located := false
		for _, resource := range resources {
			if blobOffset >= resource.base && blobOffset+blobSize >= blobOffset && blobOffset+blobSize <= resource.base+resource.resource.originalSize {
				location := wimResourceLocation{
					archive: w, resource: resource.resource,
					blobOffset: blobOffset - resource.base, blobSize: blobSize,
					lookupPart: entry.part, refCount: entry.refCount,
				}
				w.addResourceLocation(string(entry.hash[:]), location)
				located = true
				break
			}
		}
		if !located {
			return fmt.Errorf("wim: solid blob offset %#x size %#x exceeds resources", blobOffset, blobSize)
		}
	}
	return nil
}

func (w *Archive) loadSolidResource(resource wimResource) (wimResource, error) {
	if err := w.resourceBounds(resource); err != nil {
		return resource, err
	}
	if resource.size < 16 {
		return resource, fmt.Errorf("resource is smaller than its header")
	}
	header := make([]byte, 16)
	if err := readWIMFullAt(w.file, header, resource.offset); err != nil {
		return resource, err
	}
	resource.originalSize = int64(binary.LittleEndian.Uint64(header[0:8]))
	resource.chunkSize = int(binary.LittleEndian.Uint32(header[8:12]))
	resource.compression = binary.LittleEndian.Uint32(header[12:16])
	if resource.originalSize <= 0 || resource.chunkSize <= 0 || resource.chunkSize&(resource.chunkSize-1) != 0 {
		return resource, fmt.Errorf("invalid uncompressed size or chunk size")
	}
	if resource.compression > 3 {
		return resource, fmt.Errorf("unknown compression format %d", resource.compression)
	}
	return resource, nil
}

// List returns the direct children of a WIM path. The root contains one
// directory per image.
func (w *Archive) List(name string) ([]EntryInfo, error) {
	entries, err := w.dirEntries(name)
	if err != nil {
		return nil, err
	}
	result := make([]EntryInfo, len(entries))
	for i, entry := range entries {
		result[i] = entry.info()
	}
	return result, nil
}

func (entry entry) info() EntryInfo {
	return EntryInfo{
		Name: entry.name, Path: entry.path, Size: entry.size, Directory: entry.isDir,
		Attributes: entry.attrs, HardLinkID: entry.hardLink, SHA1: entry.hash,
		CreationTime: entry.creationTime, LastAccessTime: entry.lastAccessTime, LastWriteTime: entry.lastWriteTime,
	}
}

// Stat returns portable metadata for one image path.
func (w *Archive) Stat(name string) (EntryInfo, error) {
	entry, err := w.lookupPath(name)
	if err != nil {
		return EntryInfo{}, err
	}
	return entry.info(), nil
}

// Walk visits descendants of a WIM path without materializing a path list.
// Directory entries are visited before their children; returning an error
// stops traversal immediately.
func (w *Archive) Walk(name string, visit func(EntryInfo) error) error {
	if visit == nil {
		return fmt.Errorf("wim: nil walk visitor")
	}
	entries, err := w.dirEntries(name)
	if err != nil {
		return err
	}
	pending := make([]entry, len(entries))
	for index := range entries {
		pending[len(entries)-1-index] = entries[index]
	}
	for len(pending) != 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if err := visit(current.info()); err != nil {
			return err
		}
		if !current.isDir {
			continue
		}
		children, err := w.dirEntries(current.path)
		if err != nil {
			return err
		}
		for index := len(children) - 1; index >= 0; index-- {
			pending = append(pending, children[index])
		}
	}
	return nil
}

// OpenFile returns a random-access view of a file in an image.
func (w *Archive) OpenFile(name string) (starfile.File, error) {
	entry, err := w.lookupPath(name)
	if err != nil {
		return nil, err
	}
	if entry.isDir {
		return nil, fmt.Errorf("wim: path %q is a directory", name)
	}
	return w.newFile(entry), nil
}

// MetadataFiles returns the XML and per-image metadata resources.
func (w *Archive) MetadataFiles() []NamedFile {
	var result []NamedFile
	if file := w.virtualFile("/$metadata/xml.xml"); file != nil {
		result = append(result, NamedFile{Name: "/$metadata/xml.xml", File: file})
	}
	for _, image := range w.images {
		name := fmt.Sprintf("/$metadata/image%d_metadata.bin", image.index)
		if file := w.virtualFile(name); file != nil {
			result = append(result, NamedFile{Name: name, File: file})
		}
	}
	return result
}

// SourceSize reports the size of the archive's primary input.
func (w *Archive) SourceSize() int64 { return w.file.Size() }

func (w *Archive) String() string       { return "<wim>" }
func (w *Archive) Type() string         { return "wim" }
func (w *Archive) Freeze()              {}
func (w *Archive) Truth() starlark.Bool { return starlark.True }
func (w *Archive) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", w.Type())
}
func (w *Archive) Get(key starlark.Value) (starlark.Value, bool, error) {
	name, ok := starlark.AsString(key)
	if !ok {
		return nil, false, nil
	}
	cleaned := storage.CleanPath(name)
	if cleaned == "/" {
		return &wimDirectory{archive: w, name: "/"}, true, nil
	}
	if cleaned == "/$metadata" {
		return &wimMetadataDirectory{archive: w}, true, nil
	}
	if file := w.virtualFile(cleaned); file != nil {
		return file, true, nil
	}
	entry, err := w.lookupPath(cleaned)
	if err != nil {
		return nil, false, err
	}
	if entry.isDir {
		return &wimDirectory{archive: w, name: cleaned}, true, nil
	}
	return w.newFile(entry), true, nil
}
func (w *Archive) Attr(name string) (starlark.Value, error) {
	switch name {
	case "prefetch":
		return starlark.NewBuiltin("prefetch", w.prefetchBuiltin), nil
	case "apply":
		return starlark.NewBuiltin("apply", w.applyBuiltin), nil
	case "entry":
		return starlark.NewBuiltin("entry", w.entryBuiltin), nil
	case "resource_locations":
		return starlark.NewBuiltin("resource_locations", w.resourceLocationsBuiltin), nil
	case "resource_entries":
		return starlark.NewBuiltin("resource_entries", w.resourceEntriesBuiltin), nil
	case "missing_resources":
		return starlark.NewBuiltin("missing_resources", w.missingResourcesBuiltin), nil
	case "cache_stats":
		stats := w.cacheStore.Stats()
		var blobs bytecache.Stats
		if w.blobCache != nil {
			blobs = w.blobCache.Stats()
			stats.Bytes += blobs.Bytes
			stats.PeakBytes += blobs.PeakBytes
			stats.Entries += blobs.Entries
		}
		if w.blobHotCache != nil {
			hot := w.blobHotCache.Stats()
			stats.Bytes += hot.Bytes
			stats.PeakBytes += hot.PeakBytes
			stats.Entries += hot.Entries
		}
		w.missMu.Lock()
		recent := make([]starlark.Value, 0, min(w.missCount, 64))
		for i := w.missCount - min(w.missCount, 64); i < w.missCount; i++ {
			recent = append(recent, starlark.String(w.recentMisses[i%64]))
		}
		w.missMu.Unlock()
		return starfile.NewRecord(starlark.StringDict{
			"recent_files": starlark.NewList(recent),
			"blob_bytes":   starlark.MakeInt64(blobs.Bytes),
			"blob_hits":    starlark.MakeUint64(blobs.Hits),
			"blob_loads":   starlark.MakeUint64(blobs.Loads),
			"bytes":        starlark.MakeInt64(stats.Bytes),
			"entries":      starlark.MakeInt(stats.Entries),
			"evictions":    starlark.MakeUint64(stats.Evictions),
			"hits":         starlark.MakeUint64(stats.Hits),
			"loaded_bytes": starlark.MakeUint64(stats.LoadedBytes),
			"loads":        starlark.MakeUint64(stats.Loads),
			"misses":       starlark.MakeUint64(stats.Misses),
			"peak_bytes":   starlark.MakeInt64(stats.PeakBytes),
		}), nil
	case "files":
		values := []starlark.Value{starlark.String("/$metadata")}
		for _, image := range w.images {
			values = append(values, starlark.String(fmt.Sprintf("/image%d", image.index)))
		}
		return starlark.NewList(values), nil
	}
	return nil, nil
}
func (w *Archive) AttrNames() []string {
	return []string{"prefetch", "apply", "cache_stats", "entry", "files", "missing_resources", "resource_entries", "resource_locations"}
}

func (w *Archive) missingResourcesBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	imageIndex := 1
	limit := 100
	if err := starlark.UnpackArgs("missing_resources", args, kwargs, "image?", &imageIndex, "limit?", &limit); err != nil {
		return nil, err
	}
	if imageIndex < 1 || limit < 0 {
		return nil, fmt.Errorf("missing_resources: image must be positive and limit non-negative")
	}
	if limit == 0 {
		return starlark.NewList(nil), nil
	}
	var selected *image
	for index := range w.images {
		if w.images[index].index == imageIndex {
			selected = &w.images[index]
			break
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("missing_resources: image %d not found", imageIndex)
	}
	values := make([]starlark.Value, 0, min(limit, 100))
	pending := []entry{selected.root}
	for len(pending) > 0 {
		directory := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		children, err := w.readWIMDir(selected, directory)
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			if child.isDir {
				pending = append(pending, child)
				continue
			}
			if child.hash == ([20]byte{}) {
				continue
			}
			if _, ok := w.lookupResource(child.hash); ok {
				continue
			}
			values = append(values, starfile.NewRecord(starlark.StringDict{
				"hard_link_id": starlark.MakeUint64(child.hardLink),
				"path":         starlark.String(child.path),
				"sha1":         starlark.String(hex.EncodeToString(child.hash[:])),
			}))
			if len(values) >= limit {
				return starlark.NewList(values), nil
			}
		}
	}
	return starlark.NewList(values), nil
}

func (w *Archive) resourceEntriesBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source, chunk int
	limit := 100
	if err := starlark.UnpackArgs("resource_entries", args, kwargs, "source", &source, "chunk", &chunk, "limit?", &limit); err != nil {
		return nil, err
	}
	if source < 0 || chunk < 0 || limit < 0 {
		return nil, fmt.Errorf("resource_entries: source, chunk, and limit must be non-negative")
	}
	if limit == 0 {
		return starlark.NewList(nil), nil
	}
	values := make([]starlark.Value, 0, min(limit, 100))
	for imageIndex := range w.images {
		image := &w.images[imageIndex]
		pending := []entry{image.root}
		for len(pending) > 0 {
			directory := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			children, err := w.readWIMDir(image, directory)
			if err != nil {
				return nil, err
			}
			for _, child := range children {
				if child.isDir {
					pending = append(pending, child)
					continue
				}
				location, ok := w.lookupResource(child.hash)
				if !ok || int(location.archive.cacheSource) != source || location.resource.chunkSize <= 0 || location.blobSize <= 0 {
					continue
				}
				first := int(location.blobOffset / int64(location.resource.chunkSize))
				last := int((location.blobOffset + location.blobSize - 1) / int64(location.resource.chunkSize))
				if chunk < first || chunk > last {
					continue
				}
				values = append(values, starfile.NewRecord(starlark.StringDict{
					"blob_offset": starlark.MakeInt64(location.blobOffset),
					"path":        starlark.String(child.path),
					"sha1":        starlark.String(hex.EncodeToString(child.hash[:])),
					"size":        starlark.MakeInt64(location.blobSize),
				}))
				if len(values) >= limit {
					return starlark.NewList(values), nil
				}
			}
		}
	}
	return starlark.NewList(values), nil
}

func (w *Archive) resourceLocationsBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var digest string
	if err := starlark.UnpackArgs("resource_locations", args, kwargs, "sha1", &digest); err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(digest)
	if err != nil || len(decoded) != 20 {
		return nil, fmt.Errorf("resource_locations: sha1 must be 40 hexadecimal characters")
	}
	locations := w.resourceLocations(string(decoded))
	values := make([]starlark.Value, 0, len(locations))
	for _, location := range locations {
		values = append(values, wimResourceLocationRecord(location))
	}
	return starlark.NewList(values), nil
}

func (w *Archive) entryBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs("entry", args, kwargs, "path", &name); err != nil {
		return nil, err
	}
	entry, err := w.lookupPath(name)
	if err != nil {
		return nil, err
	}
	data := starlark.Value(starlark.None)
	if entry.hash != ([20]byte{}) {
		data = w.newFile(entry)
	}
	return starfile.NewRecord(starlark.StringDict{
		"creation_time":    starlark.MakeUint64(entry.creationTime),
		"data":             data,
		"directory":        starlark.Bool(entry.isDir),
		"file_attributes":  starlark.MakeUint(uint(entry.attrs)),
		"hard_link_id":     starlark.MakeUint64(entry.hardLink),
		"last_access_time": starlark.MakeUint64(entry.lastAccessTime),
		"last_write_time":  starlark.MakeUint64(entry.lastWriteTime),
		"name":             starlark.String(entry.name),
		"path":             starlark.String(entry.path),
		"reparse_tag":      starlark.MakeUint(uint(entry.reparseTag)),
		"security_id":      starlark.MakeUint(uint(entry.securityID)),
		"sha1":             starlark.Bytes(entry.hash[:]),
		"short_name":       starlark.String(entry.shortName),
		"stream_count":     starlark.MakeUint(uint(entry.streamCount)),
		"tagged_items":     wimTaggedItemsValue(entry.taggedItems),
	}), nil
}

func parseWIMResource(data []byte) wimResource {
	size := int64(0)
	for i := 6; i >= 0; i-- {
		size = (size << 8) | int64(data[i])
	}
	return wimResource{
		size:         size,
		flags:        data[7],
		offset:       int64(binary.LittleEndian.Uint64(data[8:16])),
		originalSize: int64(binary.LittleEndian.Uint64(data[16:24])),
	}
}

func (w *Archive) readImages() error {
	type imageMetadata struct {
		resource wimResource
		data     []byte
	}
	metadata := make([]imageMetadata, 0, min(w.imageCount, len(w.lookup)))
	for _, entry := range w.lookup {
		if entry.resource.flags&wimResourceMetadata == 0 {
			continue
		}
		index := len(metadata) + 1
		if entry.resource.originalSize <= 0 || entry.resource.originalSize >= 128*1024*1024 {
			return fmt.Errorf("wim image %d: invalid metadata size %d", index, entry.resource.originalSize)
		}
		data, err := w.readResource(entry.resource)
		if err != nil {
			return fmt.Errorf("wim image %d metadata: %w", index, err)
		}
		metadata = append(metadata, imageMetadata{entry.resource, data})
		if len(metadata) >= w.imageCount {
			break
		}
	}
	if len(metadata) == 0 && w.boot.originalSize > 0 {
		data, err := w.readResource(w.boot)
		if err != nil {
			return err
		}
		metadata = append(metadata, imageMetadata{w.boot, data})
	}
	if w.imageCount > 0 && len(metadata) != w.imageCount {
		return fmt.Errorf("wim: header declares %d images, found %d metadata resources", w.imageCount, len(metadata))
	}
	// Validate every image now, but retain decoded directory metadata only in
	// the bounded archive cache. Product selection touches every edition; that
	// must not pin them all alongside the running guest. Small
	// root/security records must own their bytes rather than alias that buffer.
	for idx, item := range metadata {
		resource, data := item.resource, item.data
		root, err := parseWIMRoot(data, idx+1)
		if err != nil {
			return fmt.Errorf("wim image %d root: %w", idx+1, err)
		}
		security, err := parseWIMSecurity(data)
		if err != nil {
			return fmt.Errorf("wim image %d security: %w", idx+1, err)
		}
		for i := range security {
			security[i] = bytes.Clone(security[i])
		}
		detachWIMEntry(&root)
		w.images = append(w.images, image{
			index:          idx + 1,
			resource:       resource,
			metadataDigest: sha256.Sum256(data),
			security:       security,
			root:           root,
			dirs:           make(map[string][]entry),
			byPath:         map[string]*entry{wimPathKey(root.path): &root},
		})
	}
	return nil
}

func parseWIMSecurity(data []byte) ([][]byte, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("truncated security block")
	}
	size := int(binary.LittleEndian.Uint32(data[0:4]))
	count := int(binary.LittleEndian.Uint32(data[4:8]))
	// Setup-media images can encode an empty security table as two zero
	// DWORDs. The root still follows the eight-byte table header.
	if size == 0 && count == 0 {
		return nil, nil
	}
	if size < 8 || size > len(data) || count > (size-8)/8 {
		return nil, fmt.Errorf("invalid security block size or descriptor count")
	}
	offset := 8 + count*8
	descriptors := make([][]byte, 0, count)
	for index := 0; index < count; index++ {
		length64 := binary.LittleEndian.Uint64(data[8+index*8 : 16+index*8])
		if length64 > uint64(size-offset) {
			return nil, fmt.Errorf("descriptor %d exceeds security block", index)
		}
		length := int(length64)
		descriptors = append(descriptors, data[offset:offset+length])
		offset += length
	}
	if padding := size - offset; padding < 0 || padding > 7 || !bytes.Equal(data[offset:size], make([]byte, padding)) {
		return nil, fmt.Errorf("security descriptors end at %#x, block ends at %#x", offset, size)
	}
	return descriptors, nil
}

func parseWIMRoot(data []byte, imageIndex int) (entry, error) {
	if len(data) < 8 {
		return entry{}, fmt.Errorf("wim: truncated security block")
	}
	securitySize := int(binary.LittleEndian.Uint32(data[0:4]))
	if securitySize == 0 && binary.LittleEndian.Uint32(data[4:8]) == 0 {
		securitySize = 8
	}
	if securitySize < 8 || securitySize >= len(data) {
		return entry{}, fmt.Errorf("wim: invalid security block")
	}
	rootOff := align8(securitySize)
	root, err := parseWIMEntry(data, rootOff, fmt.Sprintf("/image%d", imageIndex))
	if err != nil {
		return entry{}, err
	}
	root.name = fmt.Sprintf("image%d", imageIndex)
	root.path = fmt.Sprintf("/image%d", imageIndex)
	root.isDir = true
	return root, nil
}

func parseWIMEntry(data []byte, off int, base string) (entry, error) {
	if off < 0 || off > len(data)-8 {
		return entry{}, fmt.Errorf("wim: truncated directory entry at metadata offset %#x", off)
	}
	length64 := binary.LittleEndian.Uint64(data[off : off+8])
	if length64 > uint64(len(data)-off) {
		return entry{}, fmt.Errorf("wim: directory entry exceeds metadata at offset %#x", off)
	}
	length := int(length64)
	if length == 0 {
		return entry{}, nil
	}
	if off+length > len(data) || length < wimMetadataEntryBaseLen {
		return entry{}, fmt.Errorf("wim: invalid directory entry length %#x at metadata offset %#x", length, off)
	}
	shortLen := int(binary.LittleEndian.Uint16(data[off+98 : off+100]))
	nameLen := int(binary.LittleEndian.Uint16(data[off+100 : off+102]))
	nameStart := off + wimMetadataEntryBaseLen
	nameEnd := nameStart + nameLen
	if nameEnd+shortLen > off+length {
		return entry{}, fmt.Errorf("wim: invalid directory entry name")
	}
	name := utf16LEString(data[nameStart:nameEnd])
	attrs := binary.LittleEndian.Uint32(data[off+8 : off+12])
	reparseTag := uint32(0)
	hardLink := uint64(0)
	if attrs&0x400 != 0 {
		reparseTag = binary.LittleEndian.Uint32(data[off+88 : off+92])
	} else {
		hardLink = binary.LittleEndian.Uint64(data[off+88 : off+96])
	}
	entry := entry{
		name:           name,
		path:           path.Join(base, name),
		shortName:      utf16LEString(data[nameEnd : nameEnd+shortLen]),
		attrs:          attrs,
		securityID:     binary.LittleEndian.Uint32(data[off+12 : off+16]),
		subdirOff:      binary.LittleEndian.Uint64(data[off+16 : off+24]),
		creationTime:   binary.LittleEndian.Uint64(data[off+40 : off+48]),
		lastAccessTime: binary.LittleEndian.Uint64(data[off+48 : off+56]),
		lastWriteTime:  binary.LittleEndian.Uint64(data[off+56 : off+64]),
		reparseTag:     reparseTag,
		hardLink:       hardLink,
		streamCount:    binary.LittleEndian.Uint16(data[off+96 : off+98]),
		isDir:          binary.LittleEndian.Uint64(data[off+16:off+24]) != 0 || binary.LittleEndian.Uint32(data[off+8:off+12])&0x10 != 0,
	}
	copy(entry.hash[:], data[off+64:off+84])
	// Modern WIM names include terminators not counted in their lengths.
	// Tagged items follow both names, aligned relative to the dentry.
	extra := wimMetadataEntryBaseLen + nameLen + shortLen
	if nameLen != 0 {
		extra += 2
	}
	if shortLen != 0 {
		extra += 2
	}
	extra = align8(extra)
	if extra < length {
		items, err := parseWIMTaggedItems(data[off+extra : off+length])
		if err != nil {
			return entry, err
		}
		entry.taggedItems = items
		for _, item := range items {
			if item.tag == 2 {
				eas, err := parseWIMEAs(item.data)
				if err != nil {
					return entry, err
				}
				entry.extendedAttributes = append(entry.extendedAttributes, eas...)
			}
		}
	}
	return entry, nil
}

func (w *Archive) applyBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var targetValue starlark.Value
	imageIndex := 1
	source := "/"
	destination := "/"
	preserveHardLinks := true
	preserveReparsePoints := true
	if err := starlark.UnpackArgs("apply", args, kwargs,
		"target", &targetValue,
		"image?", &imageIndex,
		"source?", &source,
		"destination?", &destination,
		"hardlinks?", &preserveHardLinks,
		"reparse_points?", &preserveReparsePoints,
	); err != nil {
		return nil, err
	}
	target, ok := targetValue.(*virtualfs.Directory)
	if !ok {
		return nil, fmt.Errorf("wim.apply: got %s, want directory", targetValue.Type())
	}
	var image *image
	for index := range w.images {
		if w.images[index].index == imageIndex {
			image = &w.images[index]
			break
		}
	}
	if image == nil {
		return nil, fmt.Errorf("wim.apply: image %d not found", imageIndex)
	}
	source = storage.CleanPath(source)
	imageSource := image.root.path
	if source != "/" {
		imageSource = path.Join(image.root.path, strings.TrimPrefix(source, "/"))
	}
	root, err := w.lookupPath(imageSource)
	if err != nil {
		return nil, err
	}
	destination = storage.CleanPath(destination)
	var aliases map[wimLink]uint64
	if preserveHardLinks {
		aliases, err = w.projectedLinks(image)
		if err != nil {
			return nil, err
		}
	}
	metadataFor := func(e entry) virtualfs.Metadata {
		m := image.virtualMetadata(e, preserveHardLinks)
		if e.isDir {
			m.HardLink = 0
		} else if id := aliases[wimLink{e.hardLink, e.hash}]; id != 0 {
			m.HardLink = id
		}
		return m
	}
	files := contentFileStore{archive: w}
	if !root.isDir {
		metadata := metadataFor(root)
		if root.reparseTag != 0 && preserveReparsePoints {
			metadata.ReparseTag = root.reparseTag
			metadata.ReparseData = files.newFile(root)
			target.PutFile(destination, virtualfs.FileRecord{})
		} else {
			metadata.FileAttributes &^= 0x400
			if root.reparseTag != 0 {
				target.PutFile(destination, virtualfs.FileRecord{})
			} else {
				target.PutFile(destination, virtualfs.FileRecord{File: files.newFile(root), Size: root.size})
			}
		}
		target.SetMetadata(destination, metadata)
		return starlark.None, nil
	}
	target.Mkdir(destination)
	rootMetadata := metadataFor(root)
	if root.reparseTag != 0 && preserveReparsePoints {
		rootMetadata.ReparseTag = root.reparseTag
		rootMetadata.ReparseData = files.newFile(root)
	} else if root.reparseTag != 0 {
		rootMetadata.FileAttributes &^= 0x400
	}
	target.SetMetadata(destination, rootMetadata)
	type pendingDirectory struct {
		entry       entry
		destination string
	}
	pending := []pendingDirectory{{entry: root, destination: destination}}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		children, err := w.dirEntries(current.entry.path)
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			childDestination := path.Join(current.destination, child.name)
			metadata := metadataFor(child)
			if child.reparseTag != 0 && preserveReparsePoints {
				metadata.ReparseTag = child.reparseTag
				metadata.ReparseData = files.newFile(child)
			} else if child.reparseTag != 0 {
				metadata.FileAttributes &^= 0x400
			}
			if child.isDir {
				target.Mkdir(childDestination)
				pending = append(pending, pendingDirectory{entry: child, destination: childDestination})
			} else if child.reparseTag != 0 {
				target.PutFile(childDestination, virtualfs.FileRecord{})
			} else {
				target.PutFile(childDestination, virtualfs.FileRecord{File: files.newFile(child), Size: child.size})
			}
			target.SetMetadata(childDestination, metadata)
		}
	}
	return starlark.None, nil
}

// Some Microsoft install.wim images reuse a hard-link ID for unrelated
// files. Preserve real aliases within each unnamed stream hash. Keep the raw
// IDs available through entry metadata and keep projected IDs stable across
// partial applications of the same image.
type wimLink struct {
	id   uint64
	hash [20]byte
}

func (w *Archive) projectedLinks(img *image) (map[wimLink]uint64, error) {
	w.linkMu.Lock()
	defer w.linkMu.Unlock()
	if img.linkAliases != nil {
		return img.linkAliases, nil
	}
	first := map[uint64][20]byte{}
	aliases := map[wimLink]uint64{}
	var conflicts []wimLink
	err := w.Walk(img.root.path, func(e EntryInfo) error {
		if e.Directory || e.HardLinkID == 0 {
			return nil
		}
		if original, known := first[e.HardLinkID]; !known {
			first[e.HardLinkID] = e.SHA1
		} else if original != e.SHA1 {
			key := wimLink{e.HardLinkID, e.SHA1}
			if _, seen := aliases[key]; !seen {
				aliases[key] = 0
				conflicts = append(conflicts, key)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	next := uint64(1)
	for _, key := range conflicts {
		for {
			if _, reserved := first[next]; !reserved {
				break
			}
			next++
		}
		aliases[key] = next
		next++
	}
	img.linkAliases = aliases
	return aliases, nil
}

func (image *image) virtualMetadata(entry entry, preserveHardLinks bool) virtualfs.Metadata {
	metadata := virtualfs.Metadata{
		NamedStreams:       entry.namedStreams,
		ExtendedAttributes: entry.extendedAttributes,
		FileAttributes:     entry.attrs,
		HasFileAttributes:  true,
		CreationTime:       entry.creationTime,
		LastAccessTime:     entry.lastAccessTime,
		LastWriteTime:      entry.lastWriteTime,
		HardLink:           entry.hardLink,
		ShortName:          entry.shortName,
	}
	if !preserveHardLinks {
		metadata.HardLink = 0
	}
	if int(entry.securityID) < len(image.security) {
		metadata.SecurityDescriptor = image.security[entry.securityID]
	}
	return metadata
}

// wimPathKey preserves EqualFold equivalence, including non-ASCII simple-fold
// cycles such as S/s/long-s. Lowercasing alone is not an equivalent index key.
func wimPathKey(name string) string {
	return strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII {
			if r >= 'a' && r <= 'z' {
				return r - ('a' - 'A')
			}
			return r
		}
		lowest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < lowest {
				lowest = next
			}
		}
		return lowest
	}, name)
}

func (w *Archive) lookupPath(name string) (entry, error) {
	cleaned := storage.CleanPath(name)
	key := wimPathKey(cleaned)
	for idx := range w.images {
		image := &w.images[idx]
		if !strings.HasPrefix(key+"/", wimPathKey(image.root.path)+"/") {
			continue
		}
		if found, ok := w.cachedPath(image, key); ok {
			return found, nil
		}
		current := image.root
		parts := strings.Split(cleaned[len(image.root.path):], "/")
		for _, part := range parts {
			if part == "" {
				continue
			}
			children, err := w.readWIMDir(image, current)
			if err != nil {
				return entry{}, err
			}
			child, found := w.cachedPath(image, wimPathKey(current.path+"/"+part))
			if !found {
				// A concurrent cache release must not turn a valid lookup
				// into absence. The returned directory remains immutable.
				for _, candidate := range children {
					if strings.EqualFold(candidate.name, part) {
						child, found = candidate, true
						break
					}
				}
			}
			if !found {
				return entry{}, fmt.Errorf("wim: path %q not found", name)
			}
			current = child
		}
		return current, nil
	}
	return entry{}, fmt.Errorf("wim: path %q not found", name)
}

func (w *Archive) dirEntries(name string) ([]entry, error) {
	cleaned := storage.CleanPath(name)
	if cleaned == "/" {
		entries := make([]entry, 0, len(w.images))
		for _, image := range w.images {
			entries = append(entries, image.root)
		}
		return entries, nil
	}
	if cleaned == "/$metadata" {
		return nil, nil
	}
	for idx := range w.images {
		image := &w.images[idx]
		if strings.EqualFold(cleaned, image.root.path) {
			return w.readWIMDir(image, image.root)
		}
	}
	entry, err := w.lookupPath(cleaned)
	if err != nil {
		return nil, err
	}
	for idx := range w.images {
		image := &w.images[idx]
		if strings.HasPrefix(strings.ToLower(cleaned)+"/", strings.ToLower(image.root.path)+"/") {
			return w.readWIMDir(image, entry)
		}
	}
	return nil, nil
}

func (w *Archive) cachedPath(image *image, key string) (entry, bool) {
	w.directoryMu.Lock()
	defer w.directoryMu.Unlock()
	found, ok := image.byPath[key]
	if !ok {
		return entry{}, false
	}
	return *found, true
}

func (w *Archive) readWIMDir(image *image, dir entry) ([]entry, error) {
	w.directoryMu.Lock()
	defer w.directoryMu.Unlock()
	if !dir.isDir || dir.subdirOff == 0 {
		return nil, nil
	}
	key := strings.ToLower(dir.path)
	if entries, ok := image.dirs[key]; ok {
		return entries, nil
	}
	if w.legacyIDs != nil {
		return w.readLegacyDir(image, dir)
	}
	var entries []entry
	if image.compactMetadata && image.metadata == nil {
		var err error
		entries, err = w.readPackedDirectory(image, dir)
		if err != nil {
			return nil, err
		}
	} else {
		data, err := w.imageMetadata(image)
		if err != nil {
			return nil, err
		}
		for off := int(dir.subdirOff); ; {
			if off+8 > len(data) || binary.LittleEndian.Uint64(data[off:off+8]) == 0 {
				break
			}
			length := int(binary.LittleEndian.Uint64(data[off : off+8]))
			if length < wimMetadataEntryBaseLen || off+length > len(data) {
				break
			}
			entry, err := parseWIMEntry(data, off, dir.path)
			if err != nil {
				return nil, fmt.Errorf("entry at %#x under %s: %w", off, dir.path, err)
			}
			if entry.name == "" {
				break
			}
			if !validWIMName(entry.name) {
				break
			}
			if location, ok := w.lookupResource(entry.hash); ok {
				entry.size = location.blobSize
			}
			detachWIMEntry(&entry)
			entries = append(entries, entry)
			off += length
		}
	}
	// Sorting large manifest directories must not allocate a folded name on
	// every comparison. Keep the original directory-first, non-stable order.
	keys := make([]string, len(entries))
	for i := range entries {
		keys[i] = strings.ToLower(entries[i].name)
	}
	sort.Sort(foldedEntrySorter{entries, keys})
	for i := range entries {
		child := &entries[i]
		key := wimPathKey(child.path)
		if _, exists := image.byPath[key]; !exists {
			image.byPath[key] = child
		}
	}
	image.dirs[key] = entries
	return entries, nil
}

func validWIMName(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == '\ufffd' {
			return false
		}
	}
	return true
}

// resourceBounds validates physical ranges before allocations or address arithmetic.
func (w *Archive) resourceBounds(resource wimResource) error {
	if resource.originalSize < 0 || resource.size < 0 || resource.offset < 0 || w.file == nil || resource.offset > w.file.Size() || resource.size > w.file.Size()-resource.offset {
		return fmt.Errorf("wim: resource range exceeds input")
	}
	return nil
}

func readWIMFullAt(file storage.Reader, data []byte, offset int64) error {
	n, err := file.ReadAt(data, offset)
	if n == len(data) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func (w *Archive) readResource(resource wimResource) ([]byte, error) {
	if err := w.resourceBounds(resource); err != nil {
		return nil, err
	}
	if resource.originalSize > wimMaximumMetadataBytes || resource.size > wimMaximumMetadataBytes {
		return nil, fmt.Errorf("wim: eager resource exceeds %d-byte metadata limit", wimMaximumMetadataBytes)
	}
	if resource.flags&(wimResourceCompressed|wimResourceSolid) == 0 {
		if resource.originalSize != resource.size {
			return nil, fmt.Errorf("wim: stored resource size differs from original size")
		}
		data := make([]byte, resource.size)
		if err := readWIMFullAt(w.file, data, resource.offset); err != nil {
			return nil, err
		}
		return data, nil
	}
	chunks, err := w.resourceChunks(resource)
	if err != nil {
		return nil, err
	}
	// Bounds and the chunk table have been validated before allocation. Each
	// independent WIM chunk owns a disjoint output span; retain only a bounded
	// number of decoder buffers while filling the final metadata allocation.
	out := make([]byte, resource.originalSize)
	workers := 1
	if len(chunks) >= 16 && resource.originalSize >= 1<<20 {
		workers = 4
	}
	var group sync.WaitGroup
	errs := make([]error, workers)
	decode := func(worker int) {
		offset := 0
		for index, chunk := range chunks {
			start := offset
			offset += chunk.outputSize
			if offset < start || offset > len(out) {
				errs[worker] = fmt.Errorf("wim: decoded resource exceeds original size")
				return
			}
			if index%workers != worker {
				continue
			}
			data, err := w.readDerivedChunk(resource, chunk)
			if err != nil {
				errs[worker] = err
				return
			}
			if len(data) != chunk.outputSize {
				errs[worker] = fmt.Errorf("wim: decoded chunk size differs from expected size")
				return
			}
			copy(out[start:offset], data)
		}
		if offset != len(out) {
			errs[worker] = fmt.Errorf("wim: decoded resource size differs from original size")
		}
	}
	for worker := 1; worker < workers; worker++ {
		group.Add(1)
		go func() { defer group.Done(); decode(worker) }()
	}
	decode(0)
	group.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

type wimChunk struct {
	index      int
	inOffset   int64
	inSize     int64
	outputSize int
}

func (w *Archive) resourceChunks(resource wimResource) ([]wimChunk, error) {
	chunkSize := w.chunkSize
	if resource.flags&wimResourceSolid != 0 {
		chunkSize = resource.chunkSize
	}
	if resource.flags&(wimResourceCompressed|wimResourceSolid) != 0 && (chunkSize <= 0 || chunkSize > 64<<20) {
		return nil, fmt.Errorf("wim: compressed resource has invalid chunk size %d (maximum 64 MiB)", chunkSize)
	}
	if err := w.resourceBounds(resource); err != nil {
		return nil, err
	}
	if resource.originalSize == 0 {
		if resource.size != 0 {
			return nil, fmt.Errorf("wim: nonempty resource has zero original size")
		}
		return nil, nil
	}
	if resource.flags&(wimResourceCompressed|wimResourceSolid) == 0 {
		if resource.originalSize != resource.size || resource.originalSize > int64(int(^uint(0)>>1)) {
			return nil, fmt.Errorf("wim: invalid stored resource size")
		}
		return []wimChunk{{index: 0, inOffset: 0, inSize: resource.size, outputSize: int(resource.originalSize)}}, nil
	}
	chunks64 := 1 + (resource.originalSize-1)/int64(chunkSize)
	// Bound the materialized index as well as the bytes read for its table.
	if chunks64 > wimMaximumMetadataBytes/32 {
		return nil, fmt.Errorf("wim: chunk index exceeds metadata limit")
	}
	chunks := int(chunks64)
	solid := resource.flags&wimResourceSolid != 0
	entrySize := int64(4)
	if !solid && resource.size >= 1<<32 {
		entrySize = 8
	}
	tableOffset, entries := int64(0), chunks64-1
	if solid {
		tableOffset, entries = 16, chunks64
	}
	tableSize := entries * entrySize
	if tableOffset > resource.size || tableSize > resource.size-tableOffset {
		return nil, fmt.Errorf("wim: chunk table exceeds resource")
	}
	table := make([]byte, tableSize)
	if len(table) != 0 {
		if err := readWIMFullAt(w.file, table, resource.offset+tableOffset); err != nil {
			return nil, fmt.Errorf("wim: read chunk table: %w", err)
		}
	}
	dataOffset := tableOffset + tableSize
	out := make([]wimChunk, 0, chunks)
	start := dataOffset
	for index := 0; index < chunks; index++ {
		end := resource.size
		if solid {
			length := int64(binary.LittleEndian.Uint32(table[index*4:]))
			if length > resource.size-start {
				return nil, fmt.Errorf("wim: solid chunk %d exceeds resource", index)
			}
			end = start + length
		} else if index < chunks-1 {
			position := int64(index) * entrySize
			var relative uint64
			if entrySize == 8 {
				relative = binary.LittleEndian.Uint64(table[position : position+8])
			} else {
				relative = uint64(binary.LittleEndian.Uint32(table[position : position+4]))
			}
			if relative > uint64(resource.size-dataOffset) {
				return nil, fmt.Errorf("wim: chunk %d offset exceeds resource", index)
			}
			end = dataOffset + int64(relative)
		}
		outputSize := min(int64(chunkSize), resource.originalSize-int64(index)*int64(chunkSize))
		if end <= start || end-start > outputSize {
			return nil, fmt.Errorf("wim: chunk %d has invalid compressed range %d:%d", index, start, end)
		}
		out = append(out, wimChunk{index: index, inOffset: start, inSize: end - start, outputSize: int(outputSize)})
		start = end
	}
	if start != resource.size {
		return nil, fmt.Errorf("wim: chunk data does not fill resource")
	}
	return out, nil
}

func (w *Archive) readChunk(resource wimResource, chunk wimChunk) ([]byte, error) {
	return w.readChunkPrefix(resource, chunk, chunk.outputSize)
}

func (w *Archive) readChunkPrefix(resource wimResource, chunk wimChunk, prefixSize int) ([]byte, error) {
	if prefixSize <= 0 || prefixSize > chunk.outputSize {
		return nil, fmt.Errorf("wim: invalid chunk prefix %d", prefixSize)
	}
	if err := w.resourceBounds(resource); err != nil {
		return nil, err
	}
	if chunk.inOffset < 0 || chunk.inOffset > resource.size || chunk.inSize <= 0 || chunk.inSize > resource.size-chunk.inOffset || chunk.outputSize <= 0 || chunk.outputSize > 64<<20 || chunk.inSize > int64(chunk.outputSize) {
		return nil, fmt.Errorf("wim: invalid chunk bounds")
	}
	data := make([]byte, chunk.inSize)
	if err := readWIMFullAt(w.file, data, resource.offset+chunk.inOffset); err != nil {
		return nil, err
	}
	if resource.flags&(wimResourceCompressed|wimResourceSolid) == 0 || len(data) == chunk.outputSize {
		if len(data) > chunk.outputSize {
			data = data[:chunk.outputSize]
		}
		return data[:prefixSize], nil
	}
	var out []byte
	var err error
	switch {
	case resource.flags&wimResourceSolid != 0 && resource.compression == 0:
		if len(data) != chunk.outputSize {
			err = fmt.Errorf("uncompressed solid chunk has size %d, want %d", len(data), chunk.outputSize)
		} else {
			out = data
		}
	case resource.flags&wimResourceSolid != 0 && resource.compression == 1:
		out, err = xpress.HuffmanDecompress(data, chunk.outputSize)
	case resource.flags&wimResourceSolid != 0 && resource.compression == 2:
		out, err = lzx.DecompressWIMChunk(data, 15, chunk.outputSize)
	case resource.flags&wimResourceSolid != 0 && resource.compression == 3:
		if prefixSize < chunk.outputSize {
			out, err = lzms.DecompressPrefix(data, chunk.outputSize, prefixSize)
		} else {
			out, err = lzms.Decompress(data, chunk.outputSize)
		}
	case w.flags&wimFlagLZMS != 0:
		out, err = lzms.Decompress(data, chunk.outputSize)
	case w.flags&wimFlagLZX != 0:
		out, err = lzx.DecompressWIMChunk(data, 15, chunk.outputSize)
	case w.flags&wimFlagXPRESS != 0:
		out, err = xpress.HuffmanDecompress(data, chunk.outputSize)
	default:
		err = fmt.Errorf("unknown compression flags %#x", w.flags)
	}
	if err != nil {
		return nil, fmt.Errorf("chunk %d offset %#x size %#x out %d: %w", chunk.index, resource.offset+chunk.inOffset, chunk.inSize, chunk.outputSize, err)
	}
	if len(out) != prefixSize {
		return nil, fmt.Errorf("wim: chunk %d decoded %d bytes, want %d", chunk.index, len(out), chunk.outputSize)
	}
	return out, nil
}

func (w *Archive) cachedResourceChunk(resource wimResource, chunk wimChunk) ([]byte, error) {
	key := bytecache.Key{
		Source:       w.cacheSource,
		Kind:         2,
		Offset:       resource.offset,
		Size:         resource.size,
		OriginalSize: resource.originalSize,
		Index:        chunk.index,
	}
	return w.cacheStore.Get(key, func() ([]byte, error) {
		return w.readDerivedChunk(resource, chunk)
	})
}

func (w *Archive) virtualFile(name string) starfile.File {
	switch strings.ToLower(name) {
	case "/$metadata/xml.xml":
		return newResourceFile(name, w, w.xml)
	}
	for _, image := range w.images {
		if strings.EqualFold(name, fmt.Sprintf("/$metadata/image%d_metadata.bin", image.index)) {
			return newResourceFile(name, w, image.resource)
		}
	}
	return nil
}

func align8(value int) int { return (value + 7) &^ 7 }

func utf16LEString(data []byte) string {
	values := make([]uint16, 0, len(data)/2)
	for off := 0; off+1 < len(data); off += 2 {
		v := binary.LittleEndian.Uint16(data[off : off+2])
		if v == 0 {
			continue
		}
		values = append(values, v)
	}
	return string(utf16.Decode(values))
}

type wimDirectory struct {
	archive *Archive
	name    string
}

func (d *wimDirectory) String() string {
	files, err := d.files()
	if err != nil {
		return fmt.Sprintf("<wim.dir %q read error: %v>", d.name, err)
	}
	return files.String()
}
func (d *wimDirectory) Type() string         { return "directory" }
func (d *wimDirectory) Freeze()              {}
func (d *wimDirectory) Truth() starlark.Bool { return starlark.True }
func (d *wimDirectory) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", d.Type())
}
func (d *wimDirectory) Attr(name string) (starlark.Value, error) {
	if name == "files" {
		return d.files()
	}
	return nil, nil
}
func (d *wimDirectory) AttrNames() []string { return []string{"files"} }
func (d *wimDirectory) files() (*starlark.List, error) {
	if d.name == "/$metadata" {
		return d.archive.metadataFiles(), nil
	}
	entries, err := d.archive.dirEntries(d.name)
	if err != nil {
		return nil, err
	}
	values := make([]starlark.Value, 0, len(entries)+1)
	if d.name == "/" {
		values = append(values, starlark.String("/$metadata"))
	}
	for _, entry := range entries {
		values = append(values, starlark.String(entry.path))
	}
	return starlark.NewList(values), nil
}

type wimMetadataDirectory struct {
	archive *Archive
}

func (d *wimMetadataDirectory) String() string {
	return d.archive.metadataFiles().String()
}
func (d *wimMetadataDirectory) Type() string         { return "directory" }
func (d *wimMetadataDirectory) Freeze()              {}
func (d *wimMetadataDirectory) Truth() starlark.Bool { return starlark.True }
func (d *wimMetadataDirectory) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", d.Type())
}
func (d *wimMetadataDirectory) Attr(name string) (starlark.Value, error) {
	if name == "files" {
		return d.archive.metadataFiles(), nil
	}
	return nil, nil
}
func (d *wimMetadataDirectory) AttrNames() []string { return []string{"files"} }

func (w *Archive) metadataFiles() *starlark.List {
	values := []starlark.Value{starlark.String("/$metadata/xml.xml")}
	for _, image := range w.images {
		values = append(values, starlark.String(fmt.Sprintf("/$metadata/image%d_metadata.bin", image.index)))
	}
	return starlark.NewList(values)
}

type File struct {
	archive  *Archive
	entry    entry
	reader   storage.Reader
	location *wimResourceLocation
}

func (w *Archive) newFile(entry entry) *File {
	if w.legacyIDs != nil && entry.hash == ([20]byte{}) && entry.size == 0 {
		return &File{archive: w, entry: entry, reader: &starfile.Bytes{Name: entry.path}}
	}
	location, ok := w.lookupResource(entry.hash)
	if !ok {
		return &File{archive: w, entry: entry}
	}
	entry.size = location.blobSize
	return &File{
		archive:  w,
		entry:    entry,
		reader:   readerForLocation(entry.path, location),
		location: &location,
	}
}

func readerForLocation(name string, location wimResourceLocation) storage.Reader {
	if location.external != nil {
		return location.external
	}
	return newResourceFileRange(name, location.archive, location.resource, location.blobOffset, location.blobSize)
}

const solidBlobSegmentSize int64 = 32 << 20

func (f *File) ReadAt(p []byte, off int64) (int, error) {
	content := contentFile{archive: f.archive, path: f.entry.path, hash: f.entry.hash,
		size: f.entry.size, reader: f.reader,
		solidLZMS: f.location != nil && f.location.resource.flags&wimResourceSolid != 0 && f.location.resource.compression == 3}
	return content.ReadAt(p, off)
}

func (f *File) WriteAt(_ []byte, _ int64) (int, error) {
	return 0, fmt.Errorf("wim entry %q is read-only", f.entry.path)
}
func (f *File) Size() int64 { return f.entry.size }
func (f *File) String() string {
	return fmt.Sprintf("<wim.file %q size=%d>", f.entry.path, f.Size())
}
func (f *File) Type() string         { return "file" }
func (f *File) Freeze()              {}
func (f *File) Truth() starlark.Bool { return starlark.True }
func (f *File) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", f.Type())
}
func (f *File) Attr(name string) (starlark.Value, error) {
	switch name {
	case "streams":
		streams := starlark.NewDict(len(f.entry.namedStreams))
		for key, file := range f.entry.namedStreams {
			if err := streams.SetKey(starlark.String(key), file); err != nil {
				return nil, err
			}
		}
		return streams, nil
	case "metadata":
		return starfile.NewRecord(starlark.StringDict{
			"creation_time":    starlark.MakeUint64(f.entry.creationTime),
			"file_attributes":  starlark.MakeUint(uint(f.entry.attrs)),
			"hard_link_id":     starlark.MakeUint64(f.entry.hardLink),
			"last_access_time": starlark.MakeUint64(f.entry.lastAccessTime),
			"last_write_time":  starlark.MakeUint64(f.entry.lastWriteTime),
			"name":             starlark.String(f.entry.name),
			"path":             starlark.String(f.entry.path),
			"reparse_tag":      starlark.MakeUint(uint(f.entry.reparseTag)),
			"security_id":      starlark.MakeUint(uint(f.entry.securityID)),
			"sha1":             starlark.Bytes(f.entry.hash[:]),
			"short_name":       starlark.String(f.entry.shortName),
			"stream_count":     starlark.MakeUint(uint(f.entry.streamCount)),
			"tagged_items":     wimTaggedItemsValue(f.entry.taggedItems),
		}), nil
	case "resource":
		if f.location == nil {
			return starlark.None, nil
		}
		return wimResourceLocationRecord(*f.location), nil
	case "verify":
		return starlark.NewBuiltin("verify", f.verifyBuiltin), nil
	case "verify_locations":
		return starlark.NewBuiltin("verify_locations", f.verifyLocationsBuiltin), nil
	}
	return starfile.Attr(f, name), nil
}

func (f *File) verifyBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("verify", args, kwargs); err != nil {
		return nil, err
	}
	hash := sha1.New()
	if _, err := io.Copy(hash, io.NewSectionReader(f, 0, f.Size())); err != nil {
		return nil, fmt.Errorf("wim: verify %q: %w", f.entry.path, err)
	}
	actual := hash.Sum(nil)
	expected := f.entry.hash[:]
	return starfile.NewRecord(starlark.StringDict{
		"actual_sha1":   starlark.String(hex.EncodeToString(actual)),
		"expected_sha1": starlark.String(hex.EncodeToString(expected)),
		"size":          starlark.MakeInt64(f.Size()),
		"valid":         starlark.Bool(bytes.Equal(actual, expected)),
	}), nil
}

func (f *File) verifyLocationsBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("verify_locations", args, kwargs); err != nil {
		return nil, err
	}
	locations := f.archive.resourceLocations(string(f.entry.hash[:]))
	values := make([]starlark.Value, 0, len(locations))
	for _, location := range locations {
		reader := readerForLocation(f.entry.path, location)
		hash := sha1.New()
		if _, err := io.Copy(hash, io.NewSectionReader(reader, 0, location.blobSize)); err != nil {
			return nil, fmt.Errorf("wim: verify location for %q: %w", f.entry.path, err)
		}
		actual := hash.Sum(nil)
		chunk := -1
		if location.external == nil && location.resource.chunkSize > 0 {
			chunk = int(location.blobOffset / int64(location.resource.chunkSize))
		}
		source := uint64(0)
		if location.archive != nil {
			source = location.archive.cacheSource
		}
		values = append(values, starfile.NewRecord(starlark.StringDict{
			"actual_sha1": starlark.String(hex.EncodeToString(actual)),
			"blob_offset": starlark.MakeInt64(location.blobOffset),
			"chunk":       starlark.MakeInt(chunk),
			"source":      starlark.MakeUint64(source),
			"valid":       starlark.Bool(bytes.Equal(actual, f.entry.hash[:])),
		}))
	}
	return starlark.NewList(values), nil
}

func wimResourceLocationRecord(location wimResourceLocation) starlark.Value {
	resource := location.resource
	firstChunk, lastChunk := -1, -1
	if resource.chunkSize > 0 && location.blobSize > 0 {
		firstChunk = int(location.blobOffset / int64(resource.chunkSize))
		lastChunk = int((location.blobOffset + location.blobSize - 1) / int64(resource.chunkSize))
	}
	archivePart, totalParts := uint(0), uint(0)
	source := uint64(0)
	compression := "external"
	if location.archive != nil {
		archivePart = uint(location.archive.partNumber)
		totalParts = uint(location.archive.totalParts)
		source = location.archive.cacheSource
		compression = wimCompressionName(location.archive, resource)
	}
	return starfile.NewRecord(starlark.StringDict{
		"blob_offset":     starlark.MakeInt64(location.blobOffset),
		"blob_size":       starlark.MakeInt64(location.blobSize),
		"archive_part":    starlark.MakeUint(archivePart),
		"total_parts":     starlark.MakeUint(totalParts),
		"lookup_part":     starlark.MakeUint(uint(location.lookupPart)),
		"reference_count": starlark.MakeUint(uint(location.refCount)),
		"chunk_size":      starlark.MakeInt(resource.chunkSize),
		"compression":     starlark.String(compression),
		"compressed_size": starlark.MakeInt64(resource.size),
		"first_chunk":     starlark.MakeInt(firstChunk),
		"flags":           starlark.MakeUint(uint(resource.flags)),
		"last_chunk":      starlark.MakeInt(lastChunk),
		"original_size":   starlark.MakeInt64(resource.originalSize),
		"physical_offset": starlark.MakeInt64(resource.offset),
		"source":          starlark.MakeUint64(source),
	})
}
func (f *File) AttrNames() []string {
	return append(starfile.AttrNames(), "metadata", "resource", "streams", "verify", "verify_locations")
}

func wimCompressionName(archive *Archive, resource wimResource) string {
	if resource.flags&wimResourceSolid != 0 {
		switch resource.compression {
		case 0:
			return "none"
		case 1:
			return "xpress"
		case 2:
			return "lzx"
		case 3:
			return "lzms"
		default:
			return "unknown"
		}
	}
	if resource.flags&wimResourceCompressed == 0 {
		return "none"
	}
	switch {
	case archive.flags&wimFlagLZMS != 0:
		return "lzms"
	case archive.flags&wimFlagLZX != 0:
		return "lzx"
	case archive.flags&wimFlagXPRESS != 0:
		return "xpress"
	default:
		return "unknown"
	}
}

type ResourceFile struct {
	name        string
	archive     *Archive
	resource    wimResource
	offset      int64
	size        int64
	mu          sync.Mutex
	chunks      []wimChunk
	chunksErr   error
	chunksReady bool
}

func newResourceFile(name string, archive *Archive, resource wimResource) *ResourceFile {
	size := resource.originalSize
	if size == 0 {
		size = resource.size
	}
	return newResourceFileRange(name, archive, resource, 0, size)
}

func newResourceFileRange(name string, archive *Archive, resource wimResource, offset, size int64) *ResourceFile {
	return &ResourceFile{name: name, archive: archive, resource: resource, offset: offset, size: size}
}

func (f *ResourceFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset")
	}
	if err := f.archive.resourceBounds(f.resource); err != nil {
		return 0, fmt.Errorf("wim resource %q: %w", f.name, err)
	}
	raw := f.resource.flags&(wimResourceCompressed|wimResourceSolid) == 0
	if raw && f.resource.originalSize != f.resource.size {
		return 0, fmt.Errorf("wim resource %q: stored resource size differs from original size", f.name)
	}
	if f.offset < 0 || f.size < 0 || f.offset > f.resource.originalSize || f.size > f.resource.originalSize-f.offset {
		return 0, fmt.Errorf("wim resource %q: file range exceeds resource", f.name)
	}
	if off >= f.Size() {
		return 0, io.EOF
	}
	requested := len(p)
	if remaining := f.Size() - off; int64(len(p)) > remaining {
		p = p[:remaining]
	}
	if raw {
		n, err := f.archive.file.ReadAt(p, f.resource.offset+f.offset+off)
		if n < requested && err == nil {
			err = io.EOF
		}
		return n, err
	}
	chunks, err := f.resourceChunks()
	if err != nil {
		return 0, fmt.Errorf("wim resource %q: %w", f.name, err)
	}
	absoluteOffset := f.offset + off
	chunkSize := f.archive.chunkSize
	if f.resource.flags&wimResourceSolid != 0 {
		chunkSize = f.resource.chunkSize
	}
	// Decode only requested chunks, with bounded parallelism for large reads.
	// The disjoint output spans also cover unaligned solid-resource subfiles.
	// Join every worker before returning, including on error: callers may reuse
	// the destination immediately after ReadAt returns.
	if len(p) >= 128<<10 && chunkSize > 0 && len(p)/chunkSize >= 4 {
		const workers = 4
		var group sync.WaitGroup
		var counts [workers]int
		var errs [workers]error
		var starts [workers + 1]int
		first := absoluteOffset / int64(chunkSize)
		last := (absoluteOffset + int64(len(p)) - 1) / int64(chunkSize)
		for worker := 1; worker < workers; worker++ {
			starts[worker] = int((first+(last-first+1)*int64(worker)/workers)*int64(chunkSize) - absoluteOffset)
		}
		starts[workers] = len(p)
		read := func(worker int) {
			start, end := starts[worker], starts[worker+1]
			counts[worker], errs[worker] = f.readChunksAt(p[start:end], absoluteOffset+int64(start), chunks, chunkSize)
		}
		for worker := 1; worker < workers; worker++ {
			group.Add(1)
			go func() { defer group.Done(); read(worker) }()
		}
		read(0)
		group.Wait()
		n := 0
		for worker := 0; worker < workers; worker++ {
			n += counts[worker]
			if errs[worker] != nil {
				return n, errs[worker]
			}
		}
		if n < requested {
			return n, io.EOF
		}
		return n, nil
	}
	n, err := f.readChunksAt(p, absoluteOffset, chunks, chunkSize)
	if err == nil && n < requested {
		err = io.EOF
	}
	return n, err
}

func (f *ResourceFile) readChunksAt(p []byte, absoluteOffset int64, chunks []wimChunk, chunkSize int) (int, error) {
	requested := len(p)
	n := 0
	for len(p) > 0 {
		index := int(absoluteOffset / int64(chunkSize))
		if index < 0 || index >= len(chunks) {
			break
		}
		chunkOffset := int(absoluteOffset % int64(chunkSize))
		end := chunkOffset + min(len(p), chunks[index].outputSize-chunkOffset)
		chunk, err := f.archive.cachedResourceChunkRange(f.resource, chunks[index], end)
		if err != nil {
			return n, fmt.Errorf("wim resource %q: %w", f.name, err)
		}
		copied := copy(p, chunk[chunkOffset:])
		n += copied
		absoluteOffset += int64(copied)
		p = p[copied:]
	}
	if n < requested {
		return n, io.EOF
	}
	return n, nil
}
func (f *ResourceFile) WriteAt(_ []byte, _ int64) (int, error) {
	return 0, fmt.Errorf("wim resource %q is read-only", f.name)
}
func (f *ResourceFile) Size() int64 {
	return f.size
}
func (f *ResourceFile) String() string {
	return fmt.Sprintf("<wim.resource %q size=%d>", f.name, f.Size())
}
func (f *ResourceFile) Type() string         { return "file" }
func (f *ResourceFile) Freeze()              {}
func (f *ResourceFile) Truth() starlark.Bool { return starlark.True }
func (f *ResourceFile) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", f.Type())
}
func (f *ResourceFile) Attr(name string) (starlark.Value, error) {
	return starfile.Attr(f, name), nil
}
func (f *ResourceFile) AttrNames() []string { return starfile.AttrNames() }
func (f *ResourceFile) resourceChunks() ([]wimChunk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.chunksReady {
		f.chunks, f.chunksErr = f.archive.resourceChunks(f.resource)
		f.chunksReady = true
	}
	return f.chunks, f.chunksErr
}
