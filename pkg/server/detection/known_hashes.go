package detection

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

// KnownHashStore maintains an in-memory set of known-good SHA-256 hashes
// (e.g. from NSRL or local clean baselines) to suppress false positives.
type KnownHashStore struct {
	mu     sync.RWMutex
	hashes map[string]struct{}
}

// NewKnownHashStore creates an empty KnownHashStore.
func NewKnownHashStore() *KnownHashStore {
	return &KnownHashStore{hashes: make(map[string]struct{})}
}

// Add inserts one or more SHA-256 hashes (normalized to lowercase).
func (s *KnownHashStore) Add(sha256List ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range sha256List {
		if norm := normalizeSHA256(h); norm != "" {
			s.hashes[norm] = struct{}{}
		}
	}
}

// IsKnownGood reports whether sha256 is present in the clean-set.
func (s *KnownHashStore) IsKnownGood(sha256 string) bool {
	if s == nil {
		return false
	}
	norm := normalizeSHA256(sha256)
	if norm == "" {
		return false
	}
	s.mu.RLock()
	_, ok := s.hashes[norm]
	s.mu.RUnlock()
	return ok
}

// Count returns the number of known-good hashes loaded.
func (s *KnownHashStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	n := len(s.hashes)
	s.mu.RUnlock()
	return n
}

// LoadFromFile loads SHA-256 hashes (one per line, or first CSV/whitespace column)
// from path, ignoring blank lines and '#' comments.
func (s *KnownHashStore) LoadFromFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	added := 0
	scanner := bufio.NewScanner(f)
	s.mu.Lock()
	defer s.mu.Unlock()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexAny(line, ", \t"); idx > 0 {
			line = line[:idx]
		}
		if norm := normalizeSHA256(line); norm != "" {
			if _, exists := s.hashes[norm]; !exists {
				s.hashes[norm] = struct{}{}
				added++
			}
		}
	}
	return added, scanner.Err()
}

func normalizeSHA256(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) != 64 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return h
}
