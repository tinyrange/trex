package native

import (
	"bytes"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinyrange/trex/lifecycle"
	"go.starlark.net/starlark"
)

type countingReaderAt struct {
	base  io.ReaderAt
	bytes atomic.Int64
}

func (r *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.base.ReadAt(p, off)
	r.bytes.Add(int64(n))
	return n, err
}

func writeHostCacheSource(t *testing.T, size int) (string, []byte) {
	t.Helper()
	data := make([]byte, size)
	rand.New(rand.NewSource(int64(size))).Read(data)
	name := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name, data
}

// openHostCacheFile opens name through cache as a separate process would,
// counting reads that reach the original file.
func openHostCacheFile(t *testing.T, cache *HostFileCache, name string, ahead int64) (*cachedHostFile, *countingReaderAt) {
	t.Helper()
	handle, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	info, err := handle.Stat()
	if err != nil {
		t.Fatal(err)
	}
	file, err := newCachedHostFile(&osFile{name: name, file: handle, size: info.Size()}, cache, info)
	if err != nil {
		t.Fatal(err)
	}
	file.ahead = ahead
	counter := &countingReaderAt{base: handle}
	file.origin = counter
	t.Cleanup(func() { _ = file.Close() })
	return file, counter
}

func newTestHostCache(t *testing.T, root string, maxBytes int64) *HostFileCache {
	t.Helper()
	cache, err := NewHostFileCache(root, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return cache
}

func readWholeHostFile(t *testing.T, file *cachedHostFile) []byte {
	t.Helper()
	got := make([]byte, file.Size())
	if n, err := file.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("ReadAt: %d %v", n, err)
	}
	return got
}

func TestHostFileCacheServesReopenFromDisk(t *testing.T) {
	name, want := writeHostCacheSource(t, 3*int(hostCacheChunkBytes)+12345)
	root := t.TempDir()

	first, origin := openHostCacheFile(t, newTestHostCache(t, root, 64<<20), name, hostCacheReadahead)
	if got := readWholeHostFile(t, first); !bytes.Equal(got, want) {
		t.Fatal("first read differs from source")
	}
	if origin.bytes.Load() != int64(len(want)) {
		t.Fatalf("first read fetched %d bytes, want %d", origin.bytes.Load(), len(want))
	}

	// A fresh cache instance has an empty RAM layer, like a new process.
	cache := newTestHostCache(t, root, 64<<20)
	second, origin := openHostCacheFile(t, cache, name, hostCacheReadahead)
	if got := readWholeHostFile(t, second); !bytes.Equal(got, want) {
		t.Fatal("cached read differs from source")
	}
	if origin.bytes.Load() != 0 {
		t.Fatalf("reopen fetched %d bytes from the origin", origin.bytes.Load())
	}
	if s := cache.Stats(); s.DiskBytes != uint64(len(want)) || s.FetchBytes != 0 || s.Chunks != 4 {
		t.Fatalf("stats %+v", s)
	}
}

func TestHostFileCacheReadAtBoundaries(t *testing.T) {
	name, want := writeHostCacheSource(t, 2*int(hostCacheChunkBytes)+7)
	file, _ := openHostCacheFile(t, newTestHostCache(t, t.TempDir(), 64<<20), name, 0)
	span := make([]byte, 100)
	off := hostCacheChunkBytes - 50
	if n, err := file.ReadAt(span, off); err != nil || n != 100 || !bytes.Equal(span, want[off:off+100]) {
		t.Fatalf("cross-chunk read: %d %v", n, err)
	}
	tail := make([]byte, 20)
	if n, err := file.ReadAt(tail, int64(len(want))-7); err != io.EOF || n != 7 || !bytes.Equal(tail[:7], want[len(want)-7:]) {
		t.Fatalf("short tail read: %d %v", n, err)
	}
	if n, err := file.ReadAt(tail, int64(len(want))); err != io.EOF || n != 0 {
		t.Fatalf("read at EOF: %d %v", n, err)
	}
}

func TestHostFileCacheVersionChangeRefetches(t *testing.T) {
	name, want := writeHostCacheSource(t, int(hostCacheChunkBytes))
	root := t.TempDir()
	first, _ := openHostCacheFile(t, newTestHostCache(t, root, 64<<20), name, 0)
	readWholeHostFile(t, first)

	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(name, later, later); err != nil {
		t.Fatal(err)
	}
	second, origin := openHostCacheFile(t, newTestHostCache(t, root, 64<<20), name, 0)
	if got := readWholeHostFile(t, second); !bytes.Equal(got, want) || origin.bytes.Load() != int64(len(want)) {
		t.Fatalf("changed file was not fetched again: fetched %d", origin.bytes.Load())
	}
}

func TestHostFileCacheEvictsLeastRecentlyUsed(t *testing.T) {
	chunks := 6
	name, want := writeHostCacheSource(t, chunks*int(hostCacheChunkBytes))
	root := t.TempDir()
	chunkFile := hostCacheChunkBytes + 32
	limit := 3*chunkFile + 1
	cache := newTestHostCache(t, root, limit)
	file, _ := openHostCacheFile(t, cache, name, 0)
	if got := readWholeHostFile(t, file); !bytes.Equal(got, want) {
		t.Fatal("read differs from source")
	}
	s := cache.Stats()
	if s.Bytes > limit || s.Evictions == 0 {
		t.Fatalf("budget not enforced: %+v", s)
	}
	if _, err := os.Stat(cache.chunkPath(file.id, int64(chunks-1))); err != nil {
		t.Fatalf("most recent chunk evicted: %v", err)
	}
	if _, err := os.Stat(cache.chunkPath(file.id, 0)); !os.IsNotExist(err) {
		t.Fatalf("oldest chunk retained: %v", err)
	}
	// A new process sees the same bounded directory, and evicted chunks are
	// fetched again rather than treated as damage.
	rescan := newTestHostCache(t, root, limit)
	again, origin := openHostCacheFile(t, rescan, name, 0)
	if got := readWholeHostFile(t, again); !bytes.Equal(got, want) || origin.bytes.Load() == 0 {
		t.Fatalf("evicted chunks were not refetched: %d", origin.bytes.Load())
	}
	if s := rescan.Stats(); s.Bytes > limit {
		t.Fatalf("rescanned cache exceeds budget: %+v", s)
	}
}

func TestHostFileCacheRejectsDamagedChunk(t *testing.T) {
	name, _ := writeHostCacheSource(t, int(hostCacheChunkBytes))
	root := t.TempDir()
	first, _ := openHostCacheFile(t, newTestHostCache(t, root, 64<<20), name, 0)
	readWholeHostFile(t, first)
	chunk := first.cache.chunkPath(first.id, 0)
	data, err := os.ReadFile(chunk)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(chunk, data, 0o600); err != nil {
		t.Fatal(err)
	}
	second, origin := openHostCacheFile(t, newTestHostCache(t, root, 64<<20), name, 0)
	if _, err := second.ReadAt(make([]byte, 1), 0); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("damaged chunk accepted: %v", err)
	}
	if origin.bytes.Load() != 0 {
		t.Fatal("damaged chunk silently refetched")
	}
}

func TestHostFileCacheConcurrentReaders(t *testing.T) {
	name, want := writeHostCacheSource(t, 5*int(hostCacheChunkBytes)+99)
	file, origin := openHostCacheFile(t, newTestHostCache(t, t.TempDir(), 64<<20), name, hostCacheReadahead)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(worker)))
			for i := 0; i < 50; i++ {
				off := r.Int63n(int64(len(want)) - 4096)
				got := make([]byte, 4096)
				if _, err := file.ReadAt(got, off); err != nil || !bytes.Equal(got, want[off:off+4096]) {
					t.Errorf("worker %d read at %d: %v", worker, off, err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	if fetched := origin.bytes.Load(); fetched > int64(len(want)) {
		t.Fatalf("single-flight failed: fetched %d of %d bytes", fetched, len(want))
	}
}

func TestOpenHostFileCacheSelection(t *testing.T) {
	name, want := writeHostCacheSource(t, 4096)
	if err := SetHostFileCache(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetHostFileCache(DefaultHostFileCacheDirectory, DefaultHostFileCacheBytes) })
	thread := &starlark.Thread{}
	resources := lifecycle.Install(thread)
	t.Cleanup(func() { _ = resources.Close() })

	open := func(cache starlark.Value) starlark.Value {
		value, err := openBuiltin(thread, nil, starlark.Tuple{starlark.String(name)}, []starlark.Tuple{{starlark.String("cache"), cache}})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	if _, ok := open(starlark.False).(*osFile); !ok {
		t.Fatal("cache=False did not return a plain file")
	}
	cached, ok := open(starlark.True).(*cachedHostFile)
	if !ok {
		t.Fatal("cache=True did not return a cached file")
	}
	got := make([]byte, len(want))
	if _, err := cached.ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("cached open read: %v", err)
	}
	if m := resources.Metrics(); m.HostCacheFetchBytes.Load() != uint64(len(want)) || m.SourceReadBytes.Load() != uint64(len(want)) {
		t.Fatalf("metrics fetch=%d source=%d", m.HostCacheFetchBytes.Load(), m.SourceReadBytes.Load())
	}
	stats, err := cached.Attr("cache_stats")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := starlark.Call(thread, stats, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := SetHostFileCache("", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := openBuiltin(thread, nil, starlark.Tuple{starlark.String(name)}, []starlark.Tuple{{starlark.String("cache"), starlark.True}}); err == nil {
		t.Fatal("cache=True with a disabled cache succeeded")
	}
}
