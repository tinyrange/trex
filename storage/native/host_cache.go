package native

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tinyrange/trex/lifecycle"
	bytecache "github.com/tinyrange/trex/storage/cache"
	"go.starlark.net/starlark"
)

// Host file cache defaults. The directory is relative to the working
// directory of the process; recipes normally run from the repository root.
const (
	DefaultHostFileCacheDirectory = "local/cache"
	DefaultHostFileCacheBytes     = int64(64 << 30)

	hostCacheChunkBytes     = int64(1 << 20)
	hostCacheRAMBytes       = int64(256 << 20)
	hostCacheReadahead      = int64(8)
	hostCachePrefetchers    = 4
	hostCacheTouchInterval  = time.Minute
	hostCacheStaleTemporary = time.Hour
	hostCacheLayout         = "files-v1"
	hostCacheRAMKind        = uint8(0x48)
)

var hostFileCacheConfig = struct {
	sync.Mutex
	directory string
	maxBytes  int64
	caches    map[string]*HostFileCache
}{directory: DefaultHostFileCacheDirectory, maxBytes: DefaultHostFileCacheBytes, caches: map[string]*HostFileCache{}}

// SetHostFileCache configures the persistent cache used when open() reads a
// file from a network filesystem. An empty directory disables it. Files that
// are already open keep the cache they were opened with.
func SetHostFileCache(directory string, maxBytes int64) error {
	if directory != "" && maxBytes <= hostCacheChunkBytes {
		return fmt.Errorf("host file cache: max_bytes must exceed one %d-byte chunk", hostCacheChunkBytes)
	}
	hostFileCacheConfig.Lock()
	defer hostFileCacheConfig.Unlock()
	hostFileCacheConfig.directory, hostFileCacheConfig.maxBytes = directory, maxBytes
	return nil
}

// configuredHostFileCache returns the process-wide cache for the configured
// directory, sharing one index and RAM layer among all files opened there.
func configuredHostFileCache() (*HostFileCache, error) {
	hostFileCacheConfig.Lock()
	defer hostFileCacheConfig.Unlock()
	if hostFileCacheConfig.directory == "" {
		return nil, nil
	}
	root, err := filepath.Abs(hostFileCacheConfig.directory)
	if err != nil {
		return nil, err
	}
	if cache := hostFileCacheConfig.caches[root]; cache != nil {
		cache.setMaxBytes(hostFileCacheConfig.maxBytes)
		return cache, nil
	}
	cache, err := NewHostFileCache(root, hostFileCacheConfig.maxBytes)
	if err != nil {
		return nil, err
	}
	hostFileCacheConfig.caches[root] = cache
	return cache, nil
}

// HostFileCache keeps a size-bounded, persistent copy of byte ranges read from
// slow host files, normally a network filesystem mount. It stores only the
// original source bytes, never parsed or constructed data. Each chunk is an
// independent checksummed file published by atomic rename, so concurrent
// processes may share one directory: a duplicate fetch publishes identical
// bytes, and a chunk removed by another process's eviction is fetched again.
//
// Eviction removes least recently used chunks. Use time is the chunk file's
// modification time, refreshed on hits at most once per touch interval.
type HostFileCache struct {
	root     string
	maxBytes atomic.Int64
	ram      *bytecache.Cache
	sem      chan struct{}

	mu         sync.Mutex
	scanned    bool
	entries    map[string]hostCacheEntry
	bytes      int64
	sinceScan  int64
	diskBytes  atomic.Uint64
	fetchBytes atomic.Uint64
	evictions  atomic.Uint64
}

type hostCacheEntry struct {
	size int64
	used time.Time
}

// HostFileCacheStats describes one process's view of a host file cache.
type HostFileCacheStats struct {
	// Bytes is the indexed on-disk size, including other processes' chunks
	// seen at the last scan.
	Bytes, MaxBytes int64
	Chunks          int
	// DiskBytes were served from cache files; FetchBytes were read from the
	// original host files. RAM-layer hits count as neither.
	DiskBytes, FetchBytes, Evictions uint64
}

func NewHostFileCache(root string, maxBytes int64) (*HostFileCache, error) {
	if root == "" {
		return nil, fmt.Errorf("host file cache directory must not be empty")
	}
	if maxBytes <= hostCacheChunkBytes {
		return nil, fmt.Errorf("host file cache: max_bytes must exceed one %d-byte chunk", hostCacheChunkBytes)
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	c := &HostFileCache{
		root:    absolute,
		ram:     bytecache.New(hostCacheRAMBytes),
		sem:     make(chan struct{}, hostCachePrefetchers),
		entries: map[string]hostCacheEntry{},
	}
	c.maxBytes.Store(maxBytes)
	return c, nil
}

func (c *HostFileCache) setMaxBytes(maxBytes int64) { c.maxBytes.Store(maxBytes) }

func (c *HostFileCache) Stats() HostFileCacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return HostFileCacheStats{
		Bytes: c.bytes, MaxBytes: c.maxBytes.Load(), Chunks: len(c.entries),
		DiskBytes: c.diskBytes.Load(), FetchBytes: c.fetchBytes.Load(), Evictions: c.evictions.Load(),
	}
}

func (c *HostFileCache) chunkPath(id string, index int64) string {
	return filepath.Join(c.root, hostCacheLayout, id[:2], id, strconv.FormatInt(index, 10))
}

// get returns one chunk from disk, or loads it from the origin and publishes
// it. A damaged chunk is an error rather than a silent refetch.
func (c *HostFileCache) get(id string, index, length int64, load func() ([]byte, error)) (data []byte, fetched bool, err error) {
	if err := c.ensureScanned(); err != nil {
		return nil, false, err
	}
	name := c.chunkPath(id, index)
	data, err = readHTTPRangeCache(name, length)
	if err == nil {
		c.diskBytes.Add(uint64(length))
		c.touch(name, length)
		return data, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read host file cache %q (delete it to refetch): %w", name, err)
	}
	data, err = load()
	if err != nil {
		return nil, true, err
	}
	if int64(len(data)) != length {
		return nil, true, fmt.Errorf("host file cache loader returned %d bytes, want %d", len(data), length)
	}
	c.fetchBytes.Add(uint64(length))
	if err := c.publish(name, data); err != nil {
		return nil, true, err
	}
	c.account(name, length+sha256.Size)
	return data, true, nil
}

func (c *HostFileCache) publish(name string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return fmt.Errorf("create host file cache: %w", err)
	}
	partial, err := os.CreateTemp(filepath.Dir(name), ".range-*")
	if err != nil {
		return fmt.Errorf("create host file cache chunk: %w", err)
	}
	defer func() { _ = partial.Close(); _ = os.Remove(partial.Name()) }()
	sum := sha256.Sum256(data)
	if _, err = partial.Write(sum[:]); err == nil {
		_, err = partial.Write(data)
	}
	if err == nil {
		err = partial.Sync()
	}
	if closeErr := partial.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(partial.Name(), name)
	}
	if err != nil {
		return fmt.Errorf("publish host file cache chunk: %w", err)
	}
	return nil
}

func (c *HostFileCache) ensureScanned() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scanned {
		return nil
	}
	return c.scanLocked()
}

// scanLocked rebuilds the index from disk, which also counts chunks written
// by other processes since the previous scan.
func (c *HostFileCache) scanLocked() error {
	entries := map[string]hostCacheEntry{}
	var total int64
	now := time.Now()
	err := filepath.WalkDir(filepath.Join(c.root, hostCacheLayout), func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if strings.HasPrefix(d.Name(), ".range-") {
			// Interrupted publications; recent ones may still be in progress.
			if now.Sub(info.ModTime()) > hostCacheStaleTemporary {
				_ = os.Remove(name)
			}
			return nil
		}
		entries[name] = hostCacheEntry{size: info.Size(), used: info.ModTime()}
		total += info.Size()
		return nil
	})
	if err != nil {
		return fmt.Errorf("scan host file cache: %w", err)
	}
	c.entries, c.bytes, c.sinceScan, c.scanned = entries, total, 0, true
	return nil
}

func (c *HostFileCache) touch(name string, length int64) {
	now := time.Now()
	c.mu.Lock()
	entry, ok := c.entries[name]
	if ok && now.Sub(entry.used) < hostCacheTouchInterval {
		c.mu.Unlock()
		return
	}
	if !ok {
		c.bytes += length + sha256.Size
	}
	c.entries[name] = hostCacheEntry{size: length + sha256.Size, used: now}
	c.mu.Unlock()
	if err := os.Chtimes(name, now, now); err != nil && errors.Is(err, os.ErrNotExist) {
		c.mu.Lock()
		if entry, ok := c.entries[name]; ok {
			c.bytes -= entry.size
			delete(c.entries, name)
		}
		c.mu.Unlock()
	}
}

func (c *HostFileCache) account(name string, size int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[name]; ok {
		c.bytes -= old.size
	}
	c.entries[name] = hostCacheEntry{size: size, used: time.Now()}
	c.bytes += size
	c.sinceScan += size
	limit := c.maxBytes.Load()
	// Other processes' writes are invisible until a scan. Rescan after a
	// sixteenth of the budget, or before evicting, so shared use stays bounded.
	if c.sinceScan > limit/16 || c.bytes > limit {
		if err := c.scanLocked(); err != nil {
			return
		}
	}
	if c.bytes > limit {
		c.evictLocked(limit-limit/10, name)
	}
}

// evictLocked removes least recently used chunks until the index is at or
// below target, sparing keep (the chunk just published).
func (c *HostFileCache) evictLocked(target int64, keep string) {
	type candidate struct {
		name string
		hostCacheEntry
	}
	candidates := make([]candidate, 0, len(c.entries))
	for name, entry := range c.entries {
		if name != keep {
			candidates = append(candidates, candidate{name, entry})
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].used.Before(candidates[j].used) })
	for _, victim := range candidates {
		if c.bytes <= target {
			break
		}
		if err := os.Remove(victim.name); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
		_ = os.Remove(filepath.Dir(victim.name)) // Only succeeds once the source has no chunks.
		c.bytes -= victim.size
		delete(c.entries, victim.name)
		c.evictions.Add(1)
	}
}

// hostFileIdentity names one version of a host file. A different size,
// modification time or inode (NFS fileid) selects new chunks; the old ones
// age out through eviction. An in-place rewrite preserving all three is not
// detected. The device number is excluded because automounts renumber it.
func hostFileIdentity(name string, info os.FileInfo) (string, error) {
	absolute, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	identity := fmt.Sprintf("host-file-v1\x00%s\x00%d\x00%d\x00%d", absolute, info.Size(), info.ModTime().UnixNano(), hostFileInode(info))
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:]), nil
}

// cachedHostFile serves an open host file through a HostFileCache. The
// embedded osFile still owns the native handle, extents and Starlark helpers.
type cachedHostFile struct {
	*osFile
	cache  *HostFileCache
	origin io.ReaderAt
	id     string
	key    uint64
	ahead  int64 // Readahead window in chunks; zero disables it.

	mu              sync.Mutex
	last            int64
	prefetchedUntil int64
	closed          atomic.Bool
}

func newCachedHostFile(file *osFile, cache *HostFileCache, info os.FileInfo) (*cachedHostFile, error) {
	id, err := hostFileIdentity(file.name, info)
	if err != nil {
		return nil, err
	}
	digest, _ := hex.DecodeString(id)
	return &cachedHostFile{
		osFile: file, cache: cache, origin: file.file, id: id,
		key: binary.LittleEndian.Uint64(digest), ahead: hostCacheReadahead, last: -2, prefetchedUntil: -1,
	}, nil
}

func (f *cachedHostFile) Close() error {
	f.closed.Store(true)
	return f.osFile.Close()
}

func (f *cachedHostFile) chunkCount() int64 {
	return (f.size + hostCacheChunkBytes - 1) / hostCacheChunkBytes
}

func (f *cachedHostFile) chunk(index int64) ([]byte, error) {
	return f.cache.ram.Get(bytecache.Key{Source: f.key, Kind: hostCacheRAMKind, Index: int(index)}, func() ([]byte, error) {
		start := index * hostCacheChunkBytes
		length := min(hostCacheChunkBytes, f.size-start)
		data, fetched, err := f.cache.get(f.id, index, length, func() ([]byte, error) {
			data := make([]byte, length)
			n, err := f.origin.ReadAt(data, start)
			if n == len(data) {
				return data, nil
			}
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("read %s at %d: %w", f.name, start, err)
		})
		if f.metrics != nil && err == nil {
			if fetched {
				f.metrics.HostCacheFetchBytes.Add(uint64(length))
			} else {
				f.metrics.HostCacheDiskBytes.Add(uint64(length))
			}
		}
		return data, err
	})
}

func (f *cachedHostFile) ReadAt(p []byte, off int64) (int, error) {
	if f.closed.Load() {
		return 0, os.ErrClosed
	}
	if off < 0 {
		return 0, fmt.Errorf("%s: negative offset", f.name)
	}
	done := 0
	for done < len(p) {
		position := off + int64(done)
		if position >= f.size {
			break
		}
		index := position / hostCacheChunkBytes
		f.readahead(index)
		data, err := f.chunk(index)
		if err != nil {
			return done, err
		}
		done += copy(p[done:], data[position-index*hostCacheChunkBytes:])
	}
	if f.metrics != nil && done > 0 {
		f.metrics.SourceReadBytes.Add(uint64(done))
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

// readahead prefetches a bounded window ahead of sequential access, which
// overlaps network latency for archive and image scans.
func (f *cachedHostFile) readahead(index int64) {
	f.mu.Lock()
	sequential := index == f.last || index == f.last+1
	f.last = index
	from, to := max(f.prefetchedUntil+1, index+1), min(index+f.ahead, f.chunkCount()-1)
	if !sequential || from > to {
		f.mu.Unlock()
		return
	}
	f.prefetchedUntil = to
	f.mu.Unlock()
	for next := from; next <= to; next++ {
		go func(next int64) {
			f.cache.sem <- struct{}{}
			defer func() { <-f.cache.sem }()
			if !f.closed.Load() {
				_, _ = f.chunk(next)
			}
		}(next)
	}
}

func (f *cachedHostFile) String() string { return fmt.Sprintf("<file %q cached>", f.name) }

func (f *cachedHostFile) Attr(name string) (starlark.Value, error) {
	if name == "cache_stats" {
		return starlark.NewBuiltin("cache_stats", func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs("cache_stats", args, kwargs); err != nil {
				return nil, err
			}
			s := f.cache.Stats()
			dict := starlark.NewDict(7)
			for _, item := range []struct {
				key   string
				value starlark.Value
			}{
				{"bytes", starlark.MakeInt64(s.Bytes)}, {"max_bytes", starlark.MakeInt64(s.MaxBytes)},
				{"chunks", starlark.MakeInt(s.Chunks)}, {"disk_bytes", starlark.MakeUint64(s.DiskBytes)},
				{"fetch_bytes", starlark.MakeUint64(s.FetchBytes)}, {"evictions", starlark.MakeUint64(s.Evictions)},
				{"directory", starlark.String(f.cache.root)},
			} {
				_ = dict.SetKey(starlark.String(item.key), item.value)
			}
			return dict, nil
		}), nil
	}
	return fileAttr(f, name), nil
}

func (f *cachedHostFile) AttrNames() []string {
	names := append(fileAttrNames(), "cache_stats")
	sort.Strings(names)
	return names
}

var _ lifecycle.Resource = (*cachedHostFile)(nil)
