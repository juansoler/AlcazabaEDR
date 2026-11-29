package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

// errFileChanged is returned when the file changed between the stat and the
// read: the digest of a prefix is not the digest of the file, so nothing is
// returned and nothing is cached.
var errFileChanged = errors.New("file changed while it was being hashed")

// hashEntry remembers the digest of one file identity: the same path with
// the same size and modification time is the same content.
type hashEntry struct {
	size    int64
	modTime time.Time
	sum     string
}

// hasher computes the SHA-256 of the images of newly observed processes and
// remembers the result per file identity, so that a program started twenty
// times is read from disk once. The cache is bounded: the oldest entries are
// evicted first.
type hasher struct {
	maxBytes   int64
	maxEntries int

	mu      sync.Mutex
	entries map[string]hashEntry
	order   []string // insertion order, for FIFO eviction

	hashed int64
	hits   int64
	failed int64
}

func newHasher(maxBytes int64, maxEntries int) *hasher {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &hasher{
		maxBytes:   maxBytes,
		maxEntries: maxEntries,
		entries:    make(map[string]hashEntry, maxEntries),
	}
}

// SHA256 returns the SHA-256 of the regular file at path in lower-case hex,
// or "" when the file cannot be read, is not a regular file or is larger
// than the limit. Errors are silent by design: a process that exits while
// its image is being read is normal endpoint noise, not an incident; the
// failures are counted instead.
func (h *hasher) SHA256(path string) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		h.countFailure()
		return ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > h.maxBytes {
		return ""
	}

	if sum, ok := h.cached(path, info); ok {
		return sum
	}

	digest := sha256.New()
	read, err := io.Copy(digest, io.LimitReader(f, h.maxBytes+1))
	if err != nil {
		h.countFailure()
		return ""
	}
	if read != info.Size() {
		// The file grew or shrank between the stat and the read; its digest
		// would be the digest of a prefix.
		h.countFailure()
		return ""
	}

	sum := hex.EncodeToString(digest.Sum(nil))
	h.store(path, info, sum)
	return sum
}

// cached returns the digest of the file when the identity recorded for the
// path (size and modification time) is still the identity of the open file.
func (h *hasher) cached(path string, info os.FileInfo) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	entry, ok := h.entries[path]
	if !ok || entry.size != info.Size() || !entry.modTime.Equal(info.ModTime()) {
		return "", false
	}
	h.hits++
	return entry.sum, true
}

func (h *hasher) store(path string, info os.FileInfo, sum string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.entries[path]; !exists {
		if len(h.entries) >= h.maxEntries {
			h.evictOldest()
		}
		h.order = append(h.order, path)
	}
	h.entries[path] = hashEntry{size: info.Size(), modTime: info.ModTime(), sum: sum}
	h.hashed++
}

// evictOldest removes the oldest entries until a quarter of the cache is
// free, so eviction does not run on every insert once the cache is full.
func (h *hasher) evictOldest() {
	evict := h.maxEntries / 4
	if evict < 1 {
		evict = 1
	}
	for i := 0; i < evict && len(h.order) > 0; i++ {
		delete(h.entries, h.order[0])
		h.order = h.order[1:]
	}
	// Re-slicing keeps the backing array alive; compact it once it has
	// grown well past the cache size.
	if cap(h.order) > 2*h.maxEntries {
		compacted := make([]string, len(h.order))
		copy(compacted, h.order)
		h.order = compacted
	}
}

func (h *hasher) countFailure() {
	h.mu.Lock()
	h.failed++
	h.mu.Unlock()
}

// stats reports the cache counters (used by tests and diagnostics).
func (h *hasher) stats() (hashed, hits, failed int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hashed, h.hits, h.failed
}
